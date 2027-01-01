using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>Source-bound DNS and authenticated TLS checks after Windows route readback; not an HTTP proxy.</summary>
public static class PhoneConnectivityProbe
{
    public sealed record DnsResult(IReadOnlyList<IPAddress> Addresses);
    public sealed record TlsResult(bool CertificateAndHostnameValidated,int HttpStatus,string Protocol,int? DefaultRoutePrefixLength);
    public static byte[] CreateDnsQuery(string hostname,ushort id)
    {
        if(hostname.Length is <1 or >253||hostname.Split('.').Any(x=>x.Length is <1 or >63||x.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c!='-')))throw new ArgumentException("Canonical ASCII DNS host required.");
        using var bytes=new MemoryStream();byte[] header=new byte[12];BinaryPrimitives.WriteUInt16BigEndian(header,id);BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2),0x100);BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4),1);bytes.Write(header);
        foreach(string label in hostname.Split('.')){bytes.WriteByte((byte)label.Length);bytes.Write(Encoding.ASCII.GetBytes(label));}bytes.Write(new byte[]{0,0,1,0,1});return bytes.ToArray();
    }
    private static int SkipName(ReadOnlySpan<byte> bytes,int offset)
    {
        for(int n=0;n<128;n++)
        {
            if(offset>=bytes.Length)throw new InvalidDataException("Truncated DNS name.");int size=bytes[offset++];if(size==0)return offset;
            if((size&0xC0)==0xC0){if(offset>=bytes.Length)throw new InvalidDataException("Truncated DNS pointer.");return offset+1;}
            if(size>63||offset+size>bytes.Length)throw new InvalidDataException("Invalid DNS label.");offset+=size;
        }
        throw new InvalidDataException("DNS name limit exceeded.");
    }
    public static DnsResult ParseDns(ReadOnlySpan<byte> response,ushort id)
    {
        if(response.Length<12||BinaryPrimitives.ReadUInt16BigEndian(response)!=id)throw new InvalidDataException("DNS transaction mismatch.");
        int flags=BinaryPrimitives.ReadUInt16BigEndian(response[2..]);if((flags&0xF800)!=0x8000||(flags&0x020F)!=0)throw new InvalidDataException("DNS error or truncated response.");
        if(BinaryPrimitives.ReadUInt16BigEndian(response[4..])!=1)throw new InvalidDataException("Unexpected DNS question count.");int count=BinaryPrimitives.ReadUInt16BigEndian(response[6..]);if(count is <1 or >64)throw new InvalidDataException("Unexpected DNS answer count.");
        int offset=SkipName(response,12)+4;if(offset>response.Length)throw new InvalidDataException("Truncated DNS question.");var addresses=new List<IPAddress>();
        for(int i=0;i<count;i++)
        {
            offset=SkipName(response,offset);if(offset+10>response.Length)throw new InvalidDataException("Truncated DNS answer.");
            int type=BinaryPrimitives.ReadUInt16BigEndian(response[offset..]),cls=BinaryPrimitives.ReadUInt16BigEndian(response[(offset+2)..]),size=BinaryPrimitives.ReadUInt16BigEndian(response[(offset+8)..]);offset+=10;
            if(offset+size>response.Length)throw new InvalidDataException("DNS record length exceeds response.");
            if(type==1&&cls==1&&size==4){var ip=new IPAddress(response.Slice(offset,4));TcpDirectProtocol.ValidateAddress(ip);addresses.Add(ip);}offset+=size;
        }
        if(addresses.Count==0)throw new InvalidDataException("DNS response contained no usable IPv4 answer.");return new(addresses.Distinct().ToArray());
    }
    public static async Task<DnsResult> QueryAsync(AssignedP2pSource source,IPAddress peer,IPAddress server,string hostname,CancellationToken token)
    {
        OwnedP2pRouteLease.AssertCurrentPath(source,peer,server);using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(8));
        ushort id=BinaryPrimitives.ReadUInt16LittleEndian(RandomNumberGenerator.GetBytes(2));byte[] query=CreateDnsQuery(hostname,id);
        using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);socket.Bind(new IPEndPoint(source.Address,0));await socket.ConnectAsync(new IPEndPoint(server,53),deadline.Token);await socket.SendAsync(query,SocketFlags.None,deadline.Token);
        byte[] reply=new byte[4096];int length=await socket.ReceiveAsync(reply,SocketFlags.None,deadline.Token);return ParseDns(reply.AsSpan(0,length),id);
    }
    public static async Task<TlsResult> CheckTlsAsync(AssignedP2pSource source,IPAddress peer,IPAddress destination,string hostname,CancellationToken token,bool unboundDefault=false)
    {
        _=CreateDnsQuery(hostname,1);if(!unboundDefault)OwnedP2pRouteLease.AssertCurrentPath(source,peer,destination);using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(12));
        using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);if(!unboundDefault)socket.Bind(new IPEndPoint(source.Address,0));
        try{await socket.ConnectAsync(new IPEndPoint(destination,443),deadline.Token);}
        catch(SocketException e){e.Data["SocketNativeError"]=e.NativeErrorCode;e.Data["SocketSourceMatchesAfterFailure"]=(socket.LocalEndPoint as IPEndPoint)?.Address.Equals(source.Address);throw;}
        int? defaultPrefix=null;bool sourceMatches=((IPEndPoint)socket.LocalEndPoint!).Address.Equals(source.Address);
        if(unboundDefault)
        {
            try{defaultPrefix=OwnedP2pRouteLease.AssertDefaultPath(source,peer,destination);}
            catch(Exception e){e.Data["UnboundSocketSourceMatches"]=sourceMatches;throw;}
        }
        if(!sourceMatches)throw new InvalidOperationException("TLS socket did not use the owned source.");
        using var network=new NetworkStream(socket,ownsSocket:false);using var tls=new SslStream(network,leaveInnerStreamOpen:false);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=hostname},deadline.Token);
        byte[] request=Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\nUser-Agent: HWCommShare-ConnectivityCheck\r\n\r\n");await tls.WriteAsync(request,deadline.Token);
        byte[] response=new byte[4096];int size=0;
        while(size<response.Length){int n=await tls.ReadAsync(response.AsMemory(size),deadline.Token);if(n==0)break;size+=n;if(Encoding.ASCII.GetString(response,0,size).Contains("\r\n",StringComparison.Ordinal))break;}
        string first=Encoding.ASCII.GetString(response,0,size).Split("\r\n",StringSplitOptions.None)[0];var parts=first.Split(' ');if(parts.Length<2||!parts[0].StartsWith("HTTP/",StringComparison.Ordinal)||!int.TryParse(parts[1],out int status)||status is <200 or >399)throw new InvalidDataException("No successful authenticated HTTP header was returned.");
        return new(true,status,tls.SslProtocol.ToString(),defaultPrefix);
    }
}
