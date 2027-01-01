using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.RawIp;

/// <summary>Ethernet framing for the feasibility probe, not the full forwarding/NAT implementation.</summary>
public static class PacketCodec
{
    public const int DefaultTunnelPayloadMtu = 1400;
    public const int MaxEthernetIpv4Payload = 1500;

    public static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        while (bytes.Length >= 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes);
            bytes = bytes[2..];
        }
        if (!bytes.IsEmpty) sum += (uint)bytes[0] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] V4(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length != 4 || bytes[0] is 0 or >= 224 || bytes.All(b => b == 255))
            throw new ArgumentException("A unicast IPv4 address is required.");
        return bytes;
    }

    private static void Mac(ReadOnlySpan<byte> mac)
    {
        if (mac.Length != 6 || (mac[0] & 1) != 0 || mac.SequenceEqual(new byte[6]))
            throw new ArgumentException("A unicast Ethernet address is required.");
    }

    public static byte[] ArpRequest(ReadOnlySpan<byte> ownMac, IPAddress ownIp, IPAddress peer)
    {
        Mac(ownMac);
        byte[] frame = new byte[42];
        frame.AsSpan(0, 6).Fill(255);
        ownMac.CopyTo(frame.AsSpan(6));
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x0806);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14), 1);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16), 0x0800);
        frame[18] = 6; frame[19] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(20), 1);
        ownMac.CopyTo(frame.AsSpan(22));
        V4(ownIp).CopyTo(frame, 28);
        V4(peer).CopyTo(frame, 38);
        return frame;
    }

    public static byte[]? MatchArpReply(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> ownMac, IPAddress ownIp, IPAddress peer)
    {
        int header = EthernetHeaderLength(frame, 0x0806);
        if (header == 0 || frame.Length < header + 28 || !frame[..6].SequenceEqual(ownMac)) return null;
        var arp = frame[header..];
        if (BinaryPrimitives.ReadUInt16BigEndian(arp) != 1 ||
            BinaryPrimitives.ReadUInt16BigEndian(arp[2..]) != 0x0800 || arp[4] != 6 || arp[5] != 4 ||
            BinaryPrimitives.ReadUInt16BigEndian(arp[6..]) != 2 ||
            !arp.Slice(14, 4).SequenceEqual(V4(peer)) ||
            !arp.Slice(18, 6).SequenceEqual(ownMac) || !arp.Slice(24, 4).SequenceEqual(V4(ownIp)) ||
            !frame.Slice(6, 6).SequenceEqual(arp.Slice(8, 6))) return null;
        byte[] result = arp.Slice(8, 6).ToArray();
        try { Mac(result); } catch (ArgumentException) { return null; }
        return result;
    }

    private static int EthernetHeaderLength(ReadOnlySpan<byte> frame, ushort expectedType)
    {
        if (frame.Length < 14) return 0;
        int header = 14;
        ushort type = BinaryPrimitives.ReadUInt16BigEndian(frame[12..]);
        // Actual GO captures contain an 802.1Q priority tag with VLAN ID zero.
        // Accept that representation without accepting other VLAN domains or nested tags.
        if (type == 0x8100)
        {
            if (frame.Length < 18 || (BinaryPrimitives.ReadUInt16BigEndian(frame[14..]) & 0x0fff) != 0) return 0;
            header = 18;
            type = BinaryPrimitives.ReadUInt16BigEndian(frame[16..]);
        }
        return type == expectedType ? header : 0;
    }

    public static byte[]? ExtractIpv4(ReadOnlySpan<byte> frame) =>
        TryExtractIpv4Span(frame, out var slice) ? slice.ToArray() : null;

    public static bool TryExtractIpv4Span(ReadOnlySpan<byte> frame, out ReadOnlySpan<byte> ipv4)
    {
        ipv4 = default;
        int header = EthernetHeaderLength(frame, 0x0800);
        if (header == 0 || frame.Length < header + 20) return false;
        int total = BinaryPrimitives.ReadUInt16BigEndian(frame[(header + 2)..]);
        if (total < 20 || frame.Length < header + total || frame[header] >> 4 != 4) return false;
        ipv4 = frame.Slice(header, total);
        return true;
    }

    public static byte[] EthernetIpv4(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> sourceMac, ReadOnlySpan<byte> destinationMac)
    {
        byte[] frame = new byte[14 + packet.Length];
        WriteEthernetIpv4(packet, sourceMac, destinationMac, frame);
        return frame;
    }

    public static int WriteEthernetIpv4(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> sourceMac, ReadOnlySpan<byte> destinationMac, Span<byte> frameBuffer)
    {
        Mac(sourceMac); Mac(destinationMac);
        if (packet.Length is < 20 or > MaxEthernetIpv4Payload || packet[0] >> 4 != 4 || BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length)
            throw new ArgumentException("Expected one bounded IPv4 packet.");
        int length = 14 + packet.Length;
        if (frameBuffer.Length < length) throw new ArgumentException("Frame buffer too small.", nameof(frameBuffer));
        destinationMac.CopyTo(frameBuffer);
        sourceMac.CopyTo(frameBuffer[6..]);
        frameBuffer[12] = 8;
        frameBuffer[13] = 0;
        packet.CopyTo(frameBuffer[14..]);
        return length;
    }

    public static byte[] DnsQuestion(string host, ushort transaction)
    {
        string ascii = new System.Globalization.IdnMapping().GetAscii(host.TrimEnd('.'));
        if (ascii.Length is 0 or > 253) throw new ArgumentException("Invalid DNS name.");
        using var stream = new MemoryStream();
        byte[] header = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, transaction);
        header[2] = 1; header[5] = 1;
        stream.Write(header);
        foreach (string label in ascii.Split('.'))
        {
            if (label.Length is 0 or > 63 || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
                throw new ArgumentException("Invalid DNS label.");
            stream.WriteByte((byte)label.Length);
            stream.Write(Encoding.ASCII.GetBytes(label));
        }
        stream.Write([0, 0, 1, 0, 1]);
        return stream.ToArray();
    }

    public static byte[] UdpFrame(ReadOnlySpan<byte> ownMac, ReadOnlySpan<byte> peerMac,
        IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, ReadOnlySpan<byte> payload)
    {
        Mac(ownMac); Mac(peerMac);
        if (sourcePort == 0 || destinationPort == 0 || payload.Length > 1400 - 28)
            throw new ArgumentException("Probe UDP packet exceeds its bounds.");
        byte[] src = V4(source), dst = V4(destination);
        byte[] frame = new byte[14 + 28 + payload.Length];
        peerMac.CopyTo(frame); ownMac.CopyTo(frame.AsSpan(6));
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x0800);
        var ip = frame.AsSpan(14);
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip[2..], (ushort)ip.Length);
        RandomNumberGenerator.Fill(ip.Slice(4, 2));
        ip[6] = 0x40; ip[8] = 64; ip[9] = 17;
        src.CopyTo(ip[12..]); dst.CopyTo(ip[16..]);
        BinaryPrimitives.WriteUInt16BigEndian(ip[10..], Checksum(ip[..20]));
        var udp = ip[20..];
        BinaryPrimitives.WriteUInt16BigEndian(udp, sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[2..], destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp[4..], (ushort)udp.Length);
        payload.CopyTo(udp[8..]);
        byte[] pseudo = PseudoHeader(src, dst, udp);
        ushort check = Checksum(pseudo);
        BinaryPrimitives.WriteUInt16BigEndian(udp[6..], check == 0 ? (ushort)0xffff : check);
        return frame;
    }

    private static byte[] PseudoHeader(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, ReadOnlySpan<byte> udp, byte protocol=17)
    {
        byte[] bytes = new byte[12 + udp.Length];
        source.CopyTo(bytes); destination.CopyTo(bytes.AsSpan(4)); bytes[9] = protocol;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(10), (ushort)udp.Length);
        udp.CopyTo(bytes.AsSpan(12));
        return bytes;
    }

    public static byte[] TcpProbeFrame(ReadOnlySpan<byte> ownMac,ReadOnlySpan<byte> peerMac,IPAddress source,IPAddress destination,
        ushort sourcePort,uint sequence,uint acknowledgment,byte flags)
    {
        if(sourcePort==0||flags is not (2 or 0x14))throw new ArgumentException("Only bounded SYN and cleanup RST/ACK probes are supported.");
        byte[] packet=new byte[40];packet[0]=0x45;packet[3]=40;packet[6]=0x40;packet[8]=64;packet[9]=6;
        V4(source).CopyTo(packet,12);V4(destination).CopyTo(packet,16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20),sourcePort);BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22),443);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(24),sequence);BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(28),acknowledgment);
        packet[32]=0x50;packet[33]=flags;packet[34]=0xff;packet[35]=0xff;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10),Checksum(packet.AsSpan(0,20)));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(36),Checksum(PseudoHeader(packet.AsSpan(12,4),packet.AsSpan(16,4),packet.AsSpan(20),6)));
        return EthernetIpv4(packet,ownMac,peerMac);
    }

    public sealed record TcpObservation(uint Sequence,uint Acknowledgment,byte Flags,bool ChecksumValid);
    public static TcpObservation? MatchTcpTuple(ReadOnlySpan<byte> frame,IPAddress source,IPAddress destination,ushort sourcePort,ushort destinationPort)
    {
        byte[]? packet=ExtractIpv4(frame);
        if(packet is null||packet[0]!=0x45||packet.Length<40||packet[9]!=6||
            (BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(6))&0xbfff)!=0||
            !packet.AsSpan(12,4).SequenceEqual(V4(source))||!packet.AsSpan(16,4).SequenceEqual(V4(destination))||
            BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(20))!=sourcePort||
            BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(22))!=destinationPort||
            (packet[32]>>4)*4 is <20||20+(packet[32]>>4)*4>packet.Length) return null;
        return new(BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(24)),BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(28)),packet[33],
            Checksum(packet.AsSpan(0,20))==0&&Checksum(PseudoHeader(packet.AsSpan(12,4),packet.AsSpan(16,4),packet.AsSpan(20),6))==0);
    }

    public sealed record DnsReply(int ResponseCode, int Answers, bool Truncated);

    public static DnsReply? MatchDnsReply(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> ownMac,
        ReadOnlySpan<byte> peerMac, IPAddress ownIp, IPAddress dns, ushort localPort, ReadOnlySpan<byte> question)
    {
        int ethernetHeader = EthernetHeaderLength(frame, 0x0800);
        if (ethernetHeader == 0 || frame.Length < ethernetHeader + 20 + 8 + 12 || question.Length < 17 ||
            !frame[..6].SequenceEqual(ownMac) || !frame.Slice(6, 6).SequenceEqual(peerMac)) return null;
        var ip = frame[ethernetHeader..];
        int header = (ip[0] & 15) * 4, total = BinaryPrimitives.ReadUInt16BigEndian(ip[2..]);
        if (ip[0] >> 4 != 4 || header < 20 || total < header + 20 || total > ip.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(ip[6..]) & 0xbfff) != 0 || ip[9] != 17 ||
            !ip.Slice(12, 4).SequenceEqual(V4(dns)) || !ip.Slice(16, 4).SequenceEqual(V4(ownIp)) ||
            Checksum(ip[..header]) != 0) return null;
        var udp = ip.Slice(header, total - header);
        int length = BinaryPrimitives.ReadUInt16BigEndian(udp[4..]);
        if (BinaryPrimitives.ReadUInt16BigEndian(udp) != 53 ||
            BinaryPrimitives.ReadUInt16BigEndian(udp[2..]) != localPort || length != udp.Length) return null;
        if (BinaryPrimitives.ReadUInt16BigEndian(udp[6..]) != 0 &&
            Checksum(PseudoHeader(ip.Slice(12, 4), ip.Slice(16, 4), udp)) != 0) return null;
        var body = udp[8..];
        if (body.Length < question.Length || !body[..2].SequenceEqual(question[..2]) ||
            (body[2] & 0xf8) != 0x80 || BinaryPrimitives.ReadUInt16BigEndian(body[4..]) != 1 ||
            !body.Slice(12, question.Length - 12).SequenceEqual(question[12..])) return null;
        return new(body[3] & 15, BinaryPrimitives.ReadUInt16BigEndian(body[6..]), (body[2] & 2) != 0);
    }
}
