using System.Buffers.Binary;

namespace HwCommShare.RawIp;

/// <summary>
/// Bounded IPv4 fragment reassembler (RFC 791) and DF=0 two-fragment egress splitter.
/// Drops overlapping, oversized, or stale fragments to keep memory strictly bounded.
/// </summary>
internal sealed class Ipv4FragmentReassembler
{
    internal const int DefaultMaxFlows = 32;
    internal const int DefaultMaxFragmentsPerFlow = 8;
    internal const int DefaultMaxPayloadBytes = 4096;
    internal static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(5);

    private readonly record struct Key(uint Source, uint Destination, byte Protocol, ushort Identification);

    private sealed class Assembly
    {
        internal long CreatedAt;
        internal byte[]? FirstHeader;
        internal int? ExpectedTotalPayload;
        internal readonly List<(int Start, int Length, byte[] Data)> Slices = [];
        internal int ReceivedBytes;
    }

    private readonly int maxFlows;
    private readonly int maxFragmentsPerFlow;
    private readonly int maxPayloadBytes;
    private readonly TimeSpan ttl;
    private readonly TimeProvider clock;
    private readonly Dictionary<Key, Assembly> flows = [];

    internal Ipv4FragmentReassembler(
        int maxFlows = DefaultMaxFlows,
        int maxFragmentsPerFlow = DefaultMaxFragmentsPerFlow,
        int maxPayloadBytes = DefaultMaxPayloadBytes,
        TimeSpan? ttl = null,
        TimeProvider? clock = null)
    {
        this.maxFlows = maxFlows;
        this.maxFragmentsPerFlow = maxFragmentsPerFlow;
        this.maxPayloadBytes = maxPayloadBytes;
        this.ttl = ttl ?? DefaultTtl;
        this.clock = clock ?? TimeProvider.System;
    }

    internal int ActiveFlows => flows.Count;

    internal static bool IsFragment(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4)
            return false;
        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(packet[6..]);
        return (flagsAndOffset & 0x3FFF) != 0;
    }

    internal bool TryAccept(ReadOnlySpan<byte> fragment, Span<byte> reassembledBuffer, out int reassembledLength)
    {
        reassembledLength = 0;
        Sweep();

        if (fragment.Length <= 20 || fragment[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(fragment[2..]) != fragment.Length ||
            fragment[8] <= 1 ||
            PacketCodec.Checksum(fragment[..20]) != 0)
        {
            return false;
        }

        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(fragment[6..]);
        bool moreFragments = (flagsAndOffset & 0x2000) != 0;
        int offset = (flagsAndOffset & 0x1FFF) * 8;
        int payloadLen = fragment.Length - 20;

        if (!moreFragments && offset == 0)
            return false; // Not a fragment.
        if (moreFragments && (payloadLen & 7) != 0)
            return false; // RFC 791: non-final fragments must be 8-byte multiples.
        if (offset + payloadLen > maxPayloadBytes)
            return false;

        var key = new Key(
            BinaryPrimitives.ReadUInt32BigEndian(fragment[12..]),
            BinaryPrimitives.ReadUInt32BigEndian(fragment[16..]),
            fragment[9],
            BinaryPrimitives.ReadUInt16BigEndian(fragment[4..]));

        if (!flows.TryGetValue(key, out var assembly))
        {
            if (flows.Count >= maxFlows)
                return false;
            assembly = new Assembly { CreatedAt = clock.GetTimestamp() };
            flows[key] = assembly;
        }

        if (assembly.Slices.Count >= maxFragmentsPerFlow)
        {
            flows.Remove(key);
            return false;
        }

        int newEnd = offset + payloadLen;
        foreach (var existing in assembly.Slices)
        {
            int existEnd = existing.Start + existing.Length;
            if (offset < existEnd && existing.Start < newEnd)
            {
                // Reject overlapping or duplicate fragments to prevent evasion/corruption.
                flows.Remove(key);
                return false;
            }
        }

        if (!moreFragments)
        {
            if (assembly.ExpectedTotalPayload.HasValue)
            {
                flows.Remove(key);
                return false;
            }
            assembly.ExpectedTotalPayload = newEnd;
        }

        if (offset == 0)
            assembly.FirstHeader = fragment[..20].ToArray();

        assembly.Slices.Add((offset, payloadLen, fragment[20..].ToArray()));
        assembly.ReceivedBytes += payloadLen;

        if (!assembly.ExpectedTotalPayload.HasValue ||
            assembly.FirstHeader is null ||
            assembly.ReceivedBytes != assembly.ExpectedTotalPayload.Value)
        {
            return false;
        }

        // Verify contiguous coverage [0, expectedTotal) with no gaps or out-of-range pieces.
        int expectedTotal = assembly.ExpectedTotalPayload.Value;
        assembly.Slices.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        int cursor = 0;
        foreach (var slice in assembly.Slices)
        {
            if (slice.Start != cursor)
            {
                flows.Remove(key);
                return false;
            }
            cursor += slice.Length;
        }

        if (cursor != expectedTotal)
        {
            flows.Remove(key);
            return false;
        }

        int totalPacketLen = 20 + expectedTotal;
        flows.Remove(key);
        if (reassembledBuffer.Length < totalPacketLen || totalPacketLen > ushort.MaxValue)
            return false;

        Span<byte> output = reassembledBuffer[..totalPacketLen];
        assembly.FirstHeader.CopyTo(output);
        BinaryPrimitives.WriteUInt16BigEndian(output[2..], (ushort)totalPacketLen);
        ushort clearedFlags = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(output[6..]) & 0x4000);
        BinaryPrimitives.WriteUInt16BigEndian(output[6..], clearedFlags);
        output[10] = output[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(output[10..], PacketCodec.Checksum(output[..20]));

        foreach (var slice in assembly.Slices)
            slice.Data.CopyTo(output[(20 + slice.Start)..]);

        reassembledLength = totalPacketLen;
        return true;
    }

    internal void Sweep()
    {
        if (flows.Count == 0)
            return;
        long now = clock.GetTimestamp();
        List<Key>? expired = null;
        foreach (var pair in flows)
        {
            if (clock.GetElapsedTime(pair.Value.CreatedAt, now) >= ttl)
            {
                expired ??= [];
                expired.Add(pair.Key);
            }
        }
        if (expired is null)
            return;
        foreach (var key in expired)
            flows.Remove(key);
    }

    /// <summary>
    /// Splits an oversized unfragmented IPv4 packet with DF=0 into two valid IPv4 fragments
    /// each at most <paramref name="maxMtu"/> bytes.
    /// </summary>
    internal static bool TryFragmentDf0(
        ReadOnlySpan<byte> packet,
        int maxMtu,
        Span<byte> frag1,
        out int len1,
        Span<byte> frag2,
        out int len2)
    {
        len1 = len2 = 0;
        if (maxMtu < 28 || packet.Length <= maxMtu || packet[0] != 0x45)
            return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length)
            return false;

        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(packet[6..]);
        if ((flagsAndOffset & 0x7FFF) != 0) // Must have DF=0, MF=0, Offset=0
            return false;

        int payloadLen = packet.Length - 20;
        int firstPayload = (maxMtu - 20) & ~7;
        int secondPayload = payloadLen - firstPayload;
        if (firstPayload <= 0 || secondPayload <= 0 || 20 + secondPayload > maxMtu)
            return false;

        len1 = 20 + firstPayload;
        len2 = 20 + secondPayload;
        if (frag1.Length < len1 || frag2.Length < len2)
            return false;

        Span<byte> f1 = frag1[..len1];
        packet[..20].CopyTo(f1);
        BinaryPrimitives.WriteUInt16BigEndian(f1[2..], (ushort)len1);
        BinaryPrimitives.WriteUInt16BigEndian(f1[6..], 0x2000); // MF=1, Offset=0
        f1[10] = f1[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(f1[10..], PacketCodec.Checksum(f1[..20]));
        packet.Slice(20, firstPayload).CopyTo(f1[20..]);

        Span<byte> f2 = frag2[..len2];
        packet[..20].CopyTo(f2);
        BinaryPrimitives.WriteUInt16BigEndian(f2[2..], (ushort)len2);
        BinaryPrimitives.WriteUInt16BigEndian(f2[6..], (ushort)(firstPayload / 8)); // MF=0, Offset=firstPayload/8
        f2[10] = f2[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(f2[10..], PacketCodec.Checksum(f2[..20]));
        packet.Slice(20 + firstPayload, secondPayload).CopyTo(f2[20..]);

        return true;
    }
}
