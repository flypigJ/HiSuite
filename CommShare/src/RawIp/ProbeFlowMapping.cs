using System.Buffers.Binary;
using System.Net;

namespace HwCommShare.RawIp;

public enum ProbeProtocol { UdpDns, TcpTls }

/// <summary>One controlled transport flow for testing Wintun. Not a general NAT.</summary>
public sealed class ProbeFlowMapping
{
    private readonly byte[] tunnel, physical, server;
    private readonly ushort mappedPort;
    private readonly byte protocol;
    private readonly ushort remotePort;
    private ushort? applicationPort;
    public ProbeFlowMapping(IPAddress tunnel, IPAddress physical, IPAddress server, ushort mappedPort,ProbeProtocol kind=ProbeProtocol.UdpDns)
    {
        this.tunnel=tunnel.GetAddressBytes(); this.physical=physical.GetAddressBytes(); this.server=server.GetAddressBytes();
        if(this.tunnel.Length!=4||this.physical.Length!=4||this.server.Length!=4||mappedPort==0)
            throw new ArgumentException("One IPv4 DNS mapping is required.");
        this.mappedPort=mappedPort;
        (protocol,remotePort)=kind switch {ProbeProtocol.UdpDns=>((byte)17,(ushort)53),ProbeProtocol.TcpTls=>((byte)6,(ushort)443),_=>throw new ArgumentOutOfRangeException(nameof(kind))};
    }

    public byte[]? Outbound(ReadOnlySpan<byte> input)
    {
        if(!Valid(input)||!input.Slice(12,4).SequenceEqual(tunnel)||!input.Slice(16,4).SequenceEqual(server)||
            BinaryPrimitives.ReadUInt16BigEndian(input[22..])!=remotePort) return null;
        ushort port=BinaryPrimitives.ReadUInt16BigEndian(input[20..]);
        if(port==0||applicationPort is {} existing&&existing!=port) return null;
        applicationPort=port;
        byte[] packet=input.ToArray(); physical.CopyTo(packet,12);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20),mappedPort); Rechecksum(packet);
        return packet;
    }

    public byte[]? Inbound(ReadOnlySpan<byte> input)
    {
        if(applicationPort is not {} port||!Valid(input)||!input.Slice(12,4).SequenceEqual(server)||
            !input.Slice(16,4).SequenceEqual(physical)||BinaryPrimitives.ReadUInt16BigEndian(input[20..])!=remotePort||
            BinaryPrimitives.ReadUInt16BigEndian(input[22..])!=mappedPort) return null;
        byte[] packet=input.ToArray(); tunnel.CopyTo(packet,16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22),port); Rechecksum(packet);
        return packet;
    }

    private bool Valid(ReadOnlySpan<byte> packet)
    {
        int minimum=protocol==17?28:40;
        if(packet.Length<minimum||packet.Length>1400||packet[0]!=0x45||packet[9]!=protocol||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..])!=packet.Length||
            (BinaryPrimitives.ReadUInt16BigEndian(packet[6..])&0xbfff)!=0||
            PacketCodec.Checksum(packet[..20])!=0) return false;
        if(protocol==17)return BinaryPrimitives.ReadUInt16BigEndian(packet[24..])==packet.Length-20&&
            (BinaryPrimitives.ReadUInt16BigEndian(packet[26..])==0||TransportChecksum(packet)==0);
        int tcpHeader=(packet[32]>>4)*4;
        return tcpHeader>=20&&tcpHeader<=packet.Length-20&&TransportChecksum(packet)==0;
    }

    private ushort TransportChecksum(ReadOnlySpan<byte> packet)
    {
        byte[] pseudo=new byte[12+packet.Length-20];
        packet.Slice(12,8).CopyTo(pseudo); pseudo[9]=protocol;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10),(ushort)(packet.Length-20));
        packet[20..].CopyTo(pseudo.AsSpan(12)); return PacketCodec.Checksum(pseudo);
    }

    private void Rechecksum(byte[] packet)
    {
        int field=protocol==17?26:36;
        packet[10]=packet[11]=0; packet[field]=packet[field+1]=0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10),PacketCodec.Checksum(packet.AsSpan(0,20)));
        ushort checksum=TransportChecksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(field),protocol==17&&checksum==0?(ushort)0xffff:checksum);
    }
}
