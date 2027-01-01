using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace HwCommShare.RawIp;

public sealed record WintunProbeResult(bool OrdinaryApplicationDnsVerified, bool ApplicationSourceIsTunnel,
    int TunnelPacketsReceived, int RawPacketsForwarded, int RawRepliesMapped, int TunnelPacketsDelivered,
    bool OwnedAdapterRemoved, uint TunnelInterfaceIndex)
{
    public bool ControlledUdpPathPassed=>OrdinaryApplicationDnsVerified&&ApplicationSourceIsTunnel&&RawPacketsForwarded>0&&
        RawRepliesMapped>0&&TunnelPacketsDelivered>0&&OwnedAdapterRemoved;
    public bool FullCommunicationSharingReady=>false;
    public bool DefaultRouteChanged=>false;
    public bool OtherInterfaceDnsChanged=>false;
    public bool ControlledDnsHostRouteCreated=>TunnelInterfaceIndex!=0;
    public bool ControlledDnsHostRouteRemoved=>OwnedAdapterRemoved;
    public int TransportSocketSends=>0;
}

/// <summary>One ordinary DNS socket through a temporary Wintun /32 route and real raw P2P NAT.</summary>
public static class WintunDnsProbe
{
    public static async Task<WintunProbeResult> RunAsync(VerifiedRawLink link,string dll,string host,
        CancellationToken cancellation,Action<object>? observe=null)
    {
        link.EnsureOwned();
        using var reserved=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp){ExclusiveAddressUse=true};
        reserved.Bind(new IPEndPoint(link.Source,0));
        ushort mappedPort=checked((ushort)((IPEndPoint)reserved.LocalEndPoint!).Port);
        string filter=$"ip and src host {link.Dns} and dst host {link.Source} and udp src port 53 and dst port {mappedPort}";
        using var capture=NpcapSession.Open(link.InterfaceId,filter);
        WintunAdapter? tun=null;bool removed=false,applicationSource=false,applicationVerified=false;
        int received=0,forwarded=0,mapped=0,delivered=0;uint index=0;
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(35));
        Task? application=null;
        try
        {
            tun=WintunAdapter.CreateTemporary(dll,link.Dns);index=tun.InterfaceIndex;
            observe?.Invoke(new{kind="WintunTemporaryAdapterConfigured",interfaceIndex=index,defaultRouteChanged=false,dnsChanged=false});
            while(!tun.IsReady()){link.EnsureOwned();await Task.Delay(100,budget.Token);}
            var nat=new ProbeFlowMapping(tun.Address,link.Source,link.Dns,mappedPort);
            byte[] question=PacketCodec.DnsQuestion(host,(ushort)RandomNumberGenerator.GetInt32(0,65536));
            async Task Query()
            {
                using var client=new UdpClient(AddressFamily.InterNetwork);
                // This is the application under test. It has no Bind or IP_UNICAST_IF operation.
                client.Connect(new IPEndPoint(link.Dns,53));
                applicationSource=((IPEndPoint)client.Client.LocalEndPoint!).Address.Equals(tun.Address);
                if(!applicationSource)throw new IOException("The ordinary application did not select the temporary Wintun source.");
                await client.SendAsync(question,budget.Token);
                UdpReceiveResult response=await client.ReceiveAsync(budget.Token);
                byte[] body=response.Buffer;
                applicationVerified=response.RemoteEndPoint.Address.Equals(link.Dns)&&response.RemoteEndPoint.Port==53&&
                    body.Length>=question.Length&&body.AsSpan(0,2).SequenceEqual(question.AsSpan(0,2))&&
                    (body[2]&0xfa)==0x80&&(body[3]&15)==0&&BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(6))>0&&
                    body.AsSpan(12,question.Length-12).SequenceEqual(question.AsSpan(12));
                if(!applicationVerified)throw new IOException("Ordinary application DNS response validation failed.");
            }
            application=Query();
            var idle=Stopwatch.StartNew();
            while(!application.IsCompleted)
            {
                budget.Token.ThrowIfCancellationRequested();link.EnsureOwned();
                for(int i=0;i<64;i++)
                {
                    byte[]? packet=tun.Read();if(packet is null)break;received++;
                    byte[]? translated=nat.Outbound(packet);if(translated is null)continue;
                    capture.Send(PacketCodec.EthernetIpv4(translated,link.OwnMac,link.PeerMac));forwarded++;
                }
                for(int i=0;i<64;i++)
                {
                    byte[]? frame=capture.Read();if(frame is null)break;
                    if(PacketCodec.MatchDnsReply(frame,link.OwnMac,link.PeerMac,link.Source,link.Dns,mappedPort,question) is null)continue;
                    byte[]? ip=PacketCodec.ExtractIpv4(frame);if(ip is null)continue;
                    byte[]? translated=nat.Inbound(ip);if(translated is null)continue;mapped++;
                    tun.Write(translated);delivered++;
                }
                if(idle.Elapsed>TimeSpan.FromSeconds(12))throw new TimeoutException("Controlled Wintun DNS round trip timed out.");
                await Task.Delay(2,budget.Token);
            }
            await application;
        }
        finally
        {
            budget.Cancel();if(application is not null){try{await application;}catch{}}
            if(tun is not null)
            {
                tun.Dispose();
                for(int i=0;i<30&&tun.StillPresent();i++)await Task.Delay(100);
                removed=!tun.StillPresent();
                observe?.Invoke(new{kind="WintunTemporaryAdapterCleanup",removed,interfaceIndex=index,received,forwarded,mapped,delivered});
                if(!removed)throw new IOException("The owned temporary Wintun adapter is still present after cleanup.");
            }
        }
        return new(applicationVerified,applicationSource,received,forwarded,mapped,delivered,removed,index);
    }
}
