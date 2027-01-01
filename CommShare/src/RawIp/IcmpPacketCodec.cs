using System.Buffers.Binary;

namespace HwCommShare.RawIp;

/// <summary>
/// Stateless ICMPv4 (Echo, Error, RFC 1191 PMTU Packet Too Big) and RFC 4443 ICMPv6
/// fast-reject codecs for the RawIp data plane.
/// </summary>
internal static class IcmpPacketCodec
{
    internal readonly record struct EchoTuple(byte Type, uint Source, uint Destination, ushort Identifier, ushort Sequence);

    internal readonly record struct ErrorInfo(
        byte OuterType,
        byte OuterCode,
        uint OuterSource,
        uint OuterDestination,
        int InnerOffset,
        int InnerIhl,
        byte InnerProtocol,
        uint InnerSource,
        uint InnerDestination,
        ushort InnerSourcePortOrId,
        ushort InnerDestinationPort);

    // Deterministic ULA source address (fd00:c0de::1) for synthesized ICMPv6 unreachable replies.
    private static ReadOnlySpan<byte> SyntheticIpv6Router =>
    [
        0xFD, 0x00, 0xC0, 0xDE, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    ];

    internal static bool TryReadEcho(ReadOnlySpan<byte> packet, out EchoTuple tuple)
    {
        tuple = default;
        if (packet.Length is < 28 or > PacketCodec.MaxEthernetIpv4Payload ||
            packet[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0xBFFF) != 0 ||
            packet[8] <= 1 ||
            packet[9] != 1 ||
            PacketCodec.Checksum(packet[..20]) != 0)
        {
            return false;
        }

        byte type = packet[20];
        byte code = packet[21];
        if ((type != 8 && type != 0) || code != 0)
            return false;

        if (PacketCodec.Checksum(packet[20..]) != 0)
            return false;

        tuple = new EchoTuple(
            type,
            BinaryPrimitives.ReadUInt32BigEndian(packet[12..]),
            BinaryPrimitives.ReadUInt32BigEndian(packet[16..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[24..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[26..]));
        return true;
    }

    internal static void TranslateEchoInPlace(Span<byte> packet, uint address, ushort identifier, bool outbound)
    {
        BinaryPrimitives.WriteUInt32BigEndian(packet[(outbound ? 12 : 16)..], address);
        packet[8]--;
        packet[10] = packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet[10..], PacketCodec.Checksum(packet[..20]));

        BinaryPrimitives.WriteUInt16BigEndian(packet[24..], identifier);
        packet[22] = packet[23] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet[22..], PacketCodec.Checksum(packet[20..]));
    }

    internal static bool TryReadError(ReadOnlySpan<byte> packet, out ErrorInfo info)
    {
        info = default;
        if (packet.Length is < 56 or > PacketCodec.MaxEthernetIpv4Payload ||
            packet[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0xBFFF) != 0 ||
            packet[8] <= 1 ||
            packet[9] != 1 ||
            PacketCodec.Checksum(packet[..20]) != 0)
        {
            return false;
        }

        byte outerType = packet[20];
        byte outerCode = packet[21];
        if (outerType is not (3 or 11 or 12))
            return false;

        if (PacketCodec.Checksum(packet[20..]) != 0)
            return false;

        const int innerOffset = 28;
        if (innerOffset + 20 > packet.Length || (packet[innerOffset] >> 4) != 4)
            return false;

        int innerIhl = (packet[innerOffset] & 0x0F) * 4;
        if (innerIhl < 20 || innerOffset + innerIhl + 8 > packet.Length)
            return false;

        byte innerProto = packet[innerOffset + 9];
        uint innerSrc = BinaryPrimitives.ReadUInt32BigEndian(packet[(innerOffset + 12)..]);
        uint innerDst = BinaryPrimitives.ReadUInt32BigEndian(packet[(innerOffset + 16)..]);
        int l4Offset = innerOffset + innerIhl;

        ushort srcPortOrId;
        ushort dstPort;
        if (innerProto is 6 or 17)
        {
            srcPortOrId = BinaryPrimitives.ReadUInt16BigEndian(packet[l4Offset..]);
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet[(l4Offset + 2)..]);
            if (srcPortOrId == 0 || dstPort == 0)
                return false;
        }
        else if (innerProto == 1)
        {
            if (packet[l4Offset] != 8 || packet[l4Offset + 1] != 0)
                return false;
            srcPortOrId = BinaryPrimitives.ReadUInt16BigEndian(packet[(l4Offset + 4)..]);
            dstPort = 0;
        }
        else
        {
            return false;
        }

        info = new ErrorInfo(
            outerType,
            outerCode,
            BinaryPrimitives.ReadUInt32BigEndian(packet[12..]),
            BinaryPrimitives.ReadUInt32BigEndian(packet[16..]),
            innerOffset,
            innerIhl,
            innerProto,
            innerSrc,
            innerDst,
            srcPortOrId,
            dstPort);
        return true;
    }

    internal static void TranslateErrorInPlace(Span<byte> packet, in ErrorInfo info, uint newTunnelAddress, ushort newApplicationPortOrId)
    {
        // Rewrite outer IPv4 destination (physical -> tunnel) and TTL.
        BinaryPrimitives.WriteUInt32BigEndian(packet[16..], newTunnelAddress);
        packet[8]--;
        packet[10] = packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet[10..], PacketCodec.Checksum(packet[..20]));

        // Rewrite embedded inner IPv4 source (physical -> tunnel) and recompute inner IPv4 checksum.
        Span<byte> innerHeader = packet.Slice(info.InnerOffset, info.InnerIhl);
        BinaryPrimitives.WriteUInt32BigEndian(innerHeader[12..], newTunnelAddress);
        innerHeader[10] = innerHeader[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(innerHeader[10..], PacketCodec.Checksum(innerHeader));

        // Rewrite embedded inner L4 source port or ICMP Echo identifier.
        int l4Offset = info.InnerOffset + info.InnerIhl;
        if (info.InnerProtocol is 6 or 17)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet[l4Offset..], newApplicationPortOrId);
        }
        else if (info.InnerProtocol == 1)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet[(l4Offset + 4)..], newApplicationPortOrId);
        }

        // Recompute outer ICMP checksum over the entire ICMP message.
        packet[22] = packet[23] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet[22..], PacketCodec.Checksum(packet[20..]));
    }

    /// <summary>
    /// Builds an RFC 1191 ICMPv4 Type 3 Code 4 (Fragmentation Needed and DF Set) reply
    /// advertising <paramref name="nextHopMtu"/> back to the local tunnel sender.
    /// </summary>
    internal static bool TryBuildPmtuPacketTooBig(
        ReadOnlySpan<byte> outboundPacket,
        uint routerSource,
        ushort nextHopMtu,
        Span<byte> destination,
        out int written)
    {
        written = 0;
        if (outboundPacket.Length <= nextHopMtu || outboundPacket.Length < 20 || (outboundPacket[0] >> 4) != 4)
            return false;

        int ihl = (outboundPacket[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > outboundPacket.Length)
            return false;

        int totalLen = BinaryPrimitives.ReadUInt16BigEndian(outboundPacket[2..]);
        if (totalLen != outboundPacket.Length)
            return false;

        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(outboundPacket[6..]);
        bool df = (flagsAndOffset & 0x4000) != 0;
        if (!df)
            return false;

        // Do not generate ICMP errors in response to ICMP errors (RFC 1812).
        if (outboundPacket[9] == 1 && outboundPacket.Length >= ihl + 1 && outboundPacket[ihl] is 3 or 4 or 5 or 11 or 12)
            return false;

        int quotedLen = Math.Min(ihl + 8, outboundPacket.Length);
        int replyLen = 20 + 8 + quotedLen;
        if (destination.Length < replyLen)
            return false;

        Span<byte> reply = destination[..replyLen];
        reply.Clear();
        reply[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(reply[2..], (ushort)replyLen);
        reply[8] = 64;
        reply[9] = 1; // ICMPv4
        BinaryPrimitives.WriteUInt32BigEndian(reply[12..], routerSource);
        outboundPacket.Slice(12, 4).CopyTo(reply[16..]); // reply to original sender
        BinaryPrimitives.WriteUInt16BigEndian(reply[10..], PacketCodec.Checksum(reply[..20]));

        reply[20] = 3; // Destination Unreachable
        reply[21] = 4; // Fragmentation Needed and DF Set
        BinaryPrimitives.WriteUInt16BigEndian(reply[26..], nextHopMtu);
        outboundPacket[..quotedLen].CopyTo(reply[28..]);
        BinaryPrimitives.WriteUInt16BigEndian(reply[22..], PacketCodec.Checksum(reply[20..]));

        written = replyLen;
        return true;
    }

    /// <summary>
    /// Synthesizes an RFC 4443 ICMPv6 Type 1 Code 0 (No Route to Destination) reply for
    /// outbound unicast IPv6 packets so dual-stack clients immediately fall back to IPv4.
    /// Multicast / link-local solicitation traffic returns false and is silently dropped.
    /// </summary>
    internal static bool TryBuildIpv6DestinationUnreachable(
        ReadOnlySpan<byte> packet,
        Span<byte> destination,
        out int written)
    {
        written = 0;
        if (packet.Length < 40 || (packet[0] >> 4) != 6)
            return false;

        ReadOnlySpan<byte> src = packet.Slice(8, 16);
        ReadOnlySpan<byte> dst = packet.Slice(24, 16);

        // Ignore multicast destinations (ff00::/8) and multicast or unspecified (::) sources.
        if (dst[0] == 0xFF || src[0] == 0xFF || IsAllZero(src))
            return false;

        // Ignore link-local destinations (fe80::/10) such as Neighbor Discovery.
        if (dst[0] == 0xFE && (dst[1] & 0xC0) == 0x80)
            return false;

        // Never answer an ICMPv6 error message (types 0..127).
        if (packet[6] == 58 && packet.Length >= 41 && packet[40] < 128)
            return false;

        int maxQuoted = Math.Min(packet.Length, 1280 - 48);
        int icmpLen = 8 + maxQuoted;
        int totalLen = 40 + icmpLen;
        if (destination.Length < totalLen)
            return false;

        Span<byte> reply = destination[..totalLen];
        reply.Clear();
        reply[0] = 0x60; // Version 6
        BinaryPrimitives.WriteUInt16BigEndian(reply[4..], (ushort)icmpLen);
        reply[6] = 58; // ICMPv6
        reply[7] = 64; // Hop Limit
        SyntheticIpv6Router.CopyTo(reply[8..]);
        src.CopyTo(reply[24..]);

        reply[40] = 1; // Destination Unreachable
        reply[41] = 0; // No Route to Destination
        packet[..maxQuoted].CopyTo(reply[48..]);

        ushort csum = Icmpv6Checksum(reply.Slice(8, 16), reply.Slice(24, 16), reply[40..]);
        BinaryPrimitives.WriteUInt16BigEndian(reply[42..], csum);

        written = totalLen;
        return true;
    }

    internal static ushort Icmpv6Checksum(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, ReadOnlySpan<byte> icmpv6)
    {
        uint sum = 0;
        AddSum(ref sum, source);
        AddSum(ref sum, destination);
        uint len = (uint)icmpv6.Length;
        sum += (len >> 16) & 0xFFFF;
        sum += len & 0xFFFF;
        sum += 58u; // Next Header = ICMPv6
        AddSum(ref sum, icmpv6);
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AddSum(ref uint sum, ReadOnlySpan<byte> data)
    {
        int i = 0;
        while (i + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
            i += 2;
        }
        if (i < data.Length)
            sum += (uint)data[i] << 8;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        foreach (byte b in bytes)
        {
            if (b != 0) return false;
        }
        return true;
    }
}
