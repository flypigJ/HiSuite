using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace HwCommShare.RawIp;

public interface INatPortReservation : IDisposable
{
    ushort Port { get; }
}

public sealed record NatCounters(long Created, long Expired, long Outbound, long Inbound,
    long InvalidPackets, long UnmatchedReplies, long CapacityDrops, int Active, int Quarantined, int PeakActive)
{
    public long OutboundPayloadBytes { get; init; }
    public long InboundPayloadBytes { get; init; }
}

/// <summary>One session, one pump owner. Only TCP/UDP without fragments or IPv4 options.</summary>
public sealed class Ipv4NatTable : IDisposable
{
    private readonly record struct Flow(byte Protocol, uint Remote, ushort RemotePort, ushort ApplicationPort);
    private readonly record struct Reverse(byte Protocol, uint Remote, ushort RemotePort, ushort MappedPort);
    private readonly record struct IcmpFlow(uint Remote, ushort ApplicationId);
    private readonly record struct IcmpReverse(uint Remote, ushort MappedId);
    private sealed class IcmpEntry(IcmpFlow flow, ushort mappedId, long now)
    {
        internal readonly IcmpFlow Flow = flow;
        internal readonly ushort MappedId = mappedId;
        internal long LastActivity = now;
    }
    private sealed class Entry(Flow flow, INatPortReservation reservation, long now)
    {
        internal readonly Flow Flow = flow;
        internal readonly INatPortReservation Reservation = reservation;
        internal long LastActivity = now;
        internal long? ClosingAt;
    }
    private sealed record Retired(Entry Entry, long At);
    private const int IcmpCapacity = 256;
    private readonly uint tunnel, physical;
    private readonly int capacity;
    private readonly TimeProvider clock;
    private readonly Func<byte, INatPortReservation> reserve;
    private readonly Dictionary<Flow, Entry> outbound = [];
    private readonly Dictionary<Reverse, Entry> inbound = [];
    private readonly Dictionary<IcmpFlow, IcmpEntry> icmpOutbound = [];
    private readonly Dictionary<IcmpReverse, IcmpEntry> icmpInbound = [];
    private readonly List<Retired> retired = [];
    private ushort nextIcmpId = 0x4000;
    private bool disposed;
    private long created, expired, sent, received, invalid, unmatched, capacityDrops;
    private long sentPayload, receivedPayload;
    private int peak;
    private long nextSweep = long.MaxValue;

    public Ipv4NatTable(IPAddress tunnel, IPAddress physical, int capacity = 256,
        TimeProvider? clock = null, Func<byte, INatPortReservation>? reserve = null)
    {
        this.tunnel = Address(tunnel); this.physical = Address(physical);
        if (this.tunnel == this.physical || capacity is < 1 or > 4096) throw new ArgumentException("Distinct IPv4 addresses and bounded NAT capacity required.");
        this.capacity = capacity; this.clock = clock ?? TimeProvider.System;
        this.reserve = reserve ?? (protocol => new SocketReservation(physical, protocol));
    }

    public NatCounters Counters => new(created, expired, sent, received, invalid, unmatched, capacityDrops, outbound.Count, retired.Count, peak)
    {
        OutboundPayloadBytes = sentPayload,
        InboundPayloadBytes = receivedPayload
    };
    internal (byte Protocol, ushort Port)[] ReservedPorts => outbound.Values.Concat(retired.Select(r => r.Entry))
        .Select(e => (e.Flow.Protocol, e.Reservation.Port)).ToArray();

    public byte[]? Outbound(ReadOnlySpan<byte> packet)
    {
        byte[] copy = packet.ToArray();
        return TryOutboundInPlace(copy) ? copy : null;
    }

    public bool TryOutboundInPlace(Span<byte> packet)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        Sweep();
        if (packet.Length >= 28 && packet[0] == 0x45 && packet[9] == 1)
            return TryOutboundIcmpInPlace(packet);
        if (!Ipv4TransportPacket.TryRead(packet, out var tuple) || tuple.Source != tunnel ||
            !Unicast(tuple.Destination) || tuple.Destination == physical || tuple.Destination == tunnel)
        { invalid++; return false; }
        var key = new Flow(tuple.Protocol, tuple.Destination, tuple.DestinationPort, tuple.SourcePort);
        if (!outbound.TryGetValue(key, out var entry))
        {
            // A newly observed TCP flow must start with SYN, not an old ACK/RST/FIN.
            if (tuple.Protocol == 6 && (packet[33] & 0x17) != 2) { invalid++; return false; }
            // Quarantined ports remain bound and count towards the resource limit.
            if (outbound.Count + retired.Count >= capacity) { capacityDrops++; return false; }
            var reservation = reserve(tuple.Protocol);
            if (reservation.Port == 0 || outbound.Values.Any(e => e.Flow.Protocol == tuple.Protocol && e.Reservation.Port == reservation.Port) ||
                retired.Any(r => r.Entry.Flow.Protocol == tuple.Protocol && r.Entry.Reservation.Port == reservation.Port))
            { reservation.Dispose(); throw new IOException("Port allocator did not reserve a unique port."); }
            entry = new(key, reservation, clock.GetTimestamp());
            outbound.Add(key, entry);
            inbound.Add(new(key.Protocol, key.Remote, key.RemotePort, reservation.Port), entry);
            created++; peak = Math.Max(peak, outbound.Count);
        }
        Touch(entry, packet);
        sent++;
        sentPayload += Ipv4TransportPacket.PayloadLength(packet);
        Ipv4TransportPacket.TranslateInPlace(packet, physical, entry.Reservation.Port, true);
        return true;
    }

    public byte[]? Inbound(ReadOnlySpan<byte> packet)
    {
        byte[] copy = packet.ToArray();
        return TryInboundInPlace(copy) ? copy : null;
    }

    public bool TryInboundInPlace(Span<byte> packet)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        Sweep();
        if (packet.Length >= 28 && packet[0] == 0x45 && packet[9] == 1)
            return TryInboundIcmpInPlace(packet);
        if (!Ipv4TransportPacket.TryRead(packet, out var tuple) || tuple.Destination != physical)
        { invalid++; return false; }
        if (!inbound.TryGetValue(new(tuple.Protocol, tuple.Source, tuple.SourcePort, tuple.DestinationPort), out var entry))
        { unmatched++; return false; }
        Touch(entry, packet);
        received++;
        receivedPayload += Ipv4TransportPacket.PayloadLength(packet);
        Ipv4TransportPacket.TranslateInPlace(packet, tunnel, entry.Flow.ApplicationPort, false);
        return true;
    }

    private bool TryOutboundIcmpInPlace(Span<byte> packet)
    {
        if (!IcmpPacketCodec.TryReadEcho(packet, out var echo) || echo.Type != 8 ||
            echo.Source != tunnel || !Unicast(echo.Destination) ||
            echo.Destination == physical || echo.Destination == tunnel)
        {
            invalid++;
            return false;
        }

        var key = new IcmpFlow(echo.Destination, echo.Identifier);
        long now = clock.GetTimestamp();
        if (!icmpOutbound.TryGetValue(key, out var entry))
        {
            if (icmpOutbound.Count >= IcmpCapacity)
            {
                capacityDrops++;
                return false;
            }
            ushort mappedId = AllocateIcmpId(echo.Destination);
            entry = new IcmpEntry(key, mappedId, now);
            icmpOutbound.Add(key, entry);
            icmpInbound.Add(new IcmpReverse(echo.Destination, mappedId), entry);
        }
        else
        {
            entry.LastActivity = now;
        }
        nextSweep = Math.Min(nextSweep, now + 60 * clock.TimestampFrequency);
        sent++;
        IcmpPacketCodec.TranslateEchoInPlace(packet, physical, entry.MappedId, outbound: true);
        return true;
    }

    private bool TryInboundIcmpInPlace(Span<byte> packet)
    {
        if (IcmpPacketCodec.TryReadEcho(packet, out var echo))
        {
            if (echo.Type != 0 || echo.Destination != physical)
            {
                invalid++;
                return false;
            }
            if (!icmpInbound.TryGetValue(new IcmpReverse(echo.Source, echo.Identifier), out var echoEntry))
            {
                unmatched++;
                return false;
            }
            long now = clock.GetTimestamp();
            echoEntry.LastActivity = now;
            nextSweep = Math.Min(nextSweep, now + 60 * clock.TimestampFrequency);
            received++;
            IcmpPacketCodec.TranslateEchoInPlace(packet, tunnel, echoEntry.Flow.ApplicationId, outbound: false);
            return true;
        }

        if (IcmpPacketCodec.TryReadError(packet, out var err))
        {
            if (err.OuterDestination != physical || err.InnerSource != physical)
            {
                invalid++;
                return false;
            }
            if (err.InnerProtocol is 6 or 17)
            {
                if (!inbound.TryGetValue(new(err.InnerProtocol, err.InnerDestination, err.InnerDestinationPort, err.InnerSourcePortOrId), out var flowEntry))
                {
                    unmatched++;
                    return false;
                }
                received++;
                IcmpPacketCodec.TranslateErrorInPlace(packet, in err, tunnel, flowEntry.Flow.ApplicationPort);
                return true;
            }
            if (err.InnerProtocol == 1)
            {
                if (!icmpInbound.TryGetValue(new IcmpReverse(err.InnerDestination, err.InnerSourcePortOrId), out var icmpEntry))
                {
                    unmatched++;
                    return false;
                }
                received++;
                IcmpPacketCodec.TranslateErrorInPlace(packet, in err, tunnel, icmpEntry.Flow.ApplicationId);
                return true;
            }
        }

        invalid++;
        return false;
    }

    private ushort AllocateIcmpId(uint remote)
    {
        for (int i = 0; i < 65535; i++)
        {
            ushort candidate = nextIcmpId++;
            if (candidate == 0) candidate = nextIcmpId++;
            if (!icmpInbound.ContainsKey(new IcmpReverse(remote, candidate)))
                return candidate;
        }
        throw new IOException("No synthetic ICMP Echo identifier available.");
    }

    public bool IsHostReset(ReadOnlySpan<byte> packet)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        return Ipv4TransportPacket.TryRead(packet, out var tuple) && tuple.Protocol == 6 && tuple.Source == physical &&
            (packet[33] & 4) != 0 && inbound.ContainsKey(new(6, tuple.Destination, tuple.DestinationPort, tuple.SourcePort));
    }

    private void Touch(Entry entry, ReadOnlySpan<byte> packet)
    {
        long now = clock.GetTimestamp();
        entry.LastActivity = now;
        // Preserve the first close time; late FIN/RST retransmits cannot keep a port alive forever.
        if (entry.Flow.Protocol == 6 && (packet[33] & 5) != 0) entry.ClosingAt ??= now;
        ScheduleExpiry(entry);
    }

    private void ScheduleExpiry(Entry entry)
    {
        long deadline = entry.ClosingAt is long close
            ? close + 30 * clock.TimestampFrequency
            : entry.LastActivity + (entry.Flow.Protocol == 17 ? 60 : 300) * clock.TimestampFrequency;
        nextSweep = Math.Min(nextSweep, deadline);
    }

    public void Sweep()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        long now = clock.GetTimestamp();
        if (now < nextSweep) return;
        nextSweep = long.MaxValue;
        // Dictionary removal during enumeration is supported by the .NET runtime.
        foreach (var entry in outbound.Values)
        {
            bool closing = entry.ClosingAt is {} close && clock.GetElapsedTime(close, now) >= TimeSpan.FromSeconds(30);
            var idle = entry.Flow.Protocol == 17 ? TimeSpan.FromSeconds(60) : TimeSpan.FromMinutes(5);
            if (!closing && clock.GetElapsedTime(entry.LastActivity, now) < idle)
            {
                ScheduleExpiry(entry);
                continue;
            }
            outbound.Remove(entry.Flow);
            inbound.Remove(new(entry.Flow.Protocol, entry.Flow.Remote, entry.Flow.RemotePort, entry.Reservation.Port));
            retired.Add(new(entry, now)); expired++;
        }
        for (int i = retired.Count - 1; i >= 0; i--)
        {
            // Keep exclusive sockets for two minutes after removal to reject delayed traffic before reuse.
            if (clock.GetElapsedTime(retired[i].At, now) < TimeSpan.FromMinutes(2))
            {
                nextSweep = Math.Min(nextSweep, retired[i].At + 120 * clock.TimestampFrequency);
                continue;
            }
            retired[i].Entry.Reservation.Dispose(); retired.RemoveAt(i);
        }
        foreach (var icmpEntry in icmpOutbound.Values)
        {
            if (clock.GetElapsedTime(icmpEntry.LastActivity, now) < TimeSpan.FromSeconds(60))
            {
                nextSweep = Math.Min(nextSweep, icmpEntry.LastActivity + 60 * clock.TimestampFrequency);
                continue;
            }
            icmpOutbound.Remove(icmpEntry.Flow);
            icmpInbound.Remove(new IcmpReverse(icmpEntry.Flow.Remote, icmpEntry.MappedId));
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        foreach (var entry in outbound.Values) entry.Reservation.Dispose();
        foreach (var item in retired) item.Entry.Reservation.Dispose();
        outbound.Clear(); inbound.Clear(); retired.Clear();
        icmpOutbound.Clear(); icmpInbound.Clear();
    }

    private static uint Address(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length != 4 || !Unicast(BinaryPrimitives.ReadUInt32BigEndian(bytes))) throw new ArgumentException("A unicast IPv4 address is required.");
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }
    private static bool Unicast(uint address) => address >> 24 is not (0 or 127 or >= 224);

    private sealed class SocketReservation : INatPortReservation
    {
        private readonly Socket socket;
        public ushort Port { get; }
        internal SocketReservation(IPAddress source, byte protocol)
        {
            socket = new(AddressFamily.InterNetwork, protocol == 6 ? SocketType.Stream : SocketType.Dgram,
                protocol == 6 ? ProtocolType.Tcp : ProtocolType.Udp) { ExclusiveAddressUse = true };
            try { socket.Bind(new IPEndPoint(source, 0)); Port = checked((ushort)((IPEndPoint)socket.LocalEndPoint!).Port); }
            catch { socket.Dispose(); throw; }
        }
        public void Dispose() => socket.Dispose();
    }
}
