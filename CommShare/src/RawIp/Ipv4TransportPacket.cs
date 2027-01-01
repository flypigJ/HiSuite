using System.Buffers.Binary;

namespace HwCommShare.RawIp;

/// <summary>Validated, unfragmented TCP/UDP IPv4 packets for the initial multi-flow data path.</summary>
internal static class Ipv4TransportPacket
{
    internal readonly record struct Tuple(byte Protocol, uint Source, uint Destination, ushort SourcePort, ushort DestinationPort);

    internal static bool TryRead(ReadOnlySpan<byte> packet, out Tuple tuple)
    {
        tuple = default;
        if (packet.Length is < 28 or > 1500 || packet[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0xbfff) != 0 ||
            packet[8] <= 1 || PacketCodec.Checksum(packet[..20]) != 0) return false;
        byte protocol = packet[9];
        if (protocol == 17)
        {
            if (BinaryPrimitives.ReadUInt16BigEndian(packet[24..]) != packet.Length - 20 ||
                (BinaryPrimitives.ReadUInt16BigEndian(packet[26..]) != 0 && TransportChecksum(packet) != 0)) return false;
        }
        else if (protocol == 6)
        {
            if (packet.Length < 40 || (packet[32] >> 4) * 4 is < 20 ||
                (packet[32] >> 4) * 4 > packet.Length - 20 || TransportChecksum(packet) != 0) return false;
        }
        else return false;
        tuple = new(protocol, BinaryPrimitives.ReadUInt32BigEndian(packet[12..]),
            BinaryPrimitives.ReadUInt32BigEndian(packet[16..]), BinaryPrimitives.ReadUInt16BigEndian(packet[20..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[22..]));
        return tuple.SourcePort != 0 && tuple.DestinationPort != 0;
    }

    // TryRead has validated the IPv4 and transport header lengths. A TCP
    // acknowledgement (including one with options) is not a data transfer.
    internal static int PayloadLength(ReadOnlySpan<byte> packet) =>
        packet.Length - 20 - (packet[9] == 17 ? 8 : (packet[32] >> 4) * 4);

    internal static byte[] Translate(ReadOnlySpan<byte> input, uint address, ushort port, bool outbound)
    {
        byte[] packet = input.ToArray();
        TranslateInPlace(packet, address, port, outbound);
        return packet;
    }

    internal static void TranslateInPlace(Span<byte> packet, uint address, ushort port, bool outbound)
    {
        BinaryPrimitives.WriteUInt32BigEndian(packet[(outbound ? 12 : 16)..], address);
        BinaryPrimitives.WriteUInt16BigEndian(packet[(outbound ? 20 : 22)..], port);
        packet[8]--;
        packet[10] = packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet[10..], PacketCodec.Checksum(packet[..20]));
        if (packet[9] == 6 && (packet[33] & 0x02) != 0)
            ClampTcpSynMss(packet, 1360);
        int checksumOffset = packet[9] == 17 ? 26 : 36;
        packet[checksumOffset] = packet[checksumOffset + 1] = 0;
        ushort checksum = TransportChecksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(packet[checksumOffset..], packet[9] == 17 && checksum == 0 ? (ushort)0xffff : checksum);
    }

    private static void ClampTcpSynMss(Span<byte> packet, ushort maxMss)
    {
        int tcpHeaderLen = (packet[32] >> 4) * 4;
        if (tcpHeaderLen <= 20 || 20 + tcpHeaderLen > packet.Length) return;
        int i = 40;
        int end = 20 + tcpHeaderLen;
        while (i < end)
        {
            byte kind = packet[i];
            if (kind == 0) break;
            if (kind == 1) { i++; continue; }
            if (i + 1 >= end) break;
            byte len = packet[i + 1];
            if (len < 2 || i + len > end) break;
            if (kind == 2 && len == 4)
            {
                ushort mss = BinaryPrimitives.ReadUInt16BigEndian(packet[(i + 2)..]);
                if (mss > maxMss) BinaryPrimitives.WriteUInt16BigEndian(packet[(i + 2)..], maxMss);
                break;
            }
            i += len;
        }
    }

    private static ushort TransportChecksum(ReadOnlySpan<byte> packet)
    {
        Span<byte> pseudo = stackalloc byte[12 + packet.Length - 20];
        pseudo.Clear();
        packet.Slice(12, 8).CopyTo(pseudo);
        pseudo[9] = packet[9];
        BinaryPrimitives.WriteUInt16BigEndian(pseudo[10..], (ushort)(packet.Length - 20));
        packet[20..].CopyTo(pseudo[12..]);
        return PacketCodec.Checksum(pseudo);
    }
}
