using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace HwCommShare.RawIp;

public sealed record WintunTcpProbeResult(bool CertificateAndHostnameValidated,int HttpStatus,bool ApplicationSourceIsTunnel,
    int RawPacketsForwarded,int RawRepliesMapped,bool OwnedAdapterRemoved,uint TunnelInterfaceIndex)
{
    public bool ControlledTcpPathPassed=>CertificateAndHostnameValidated&&HttpStatus is >=200 and <=399&&ApplicationSourceIsTunnel&&
        RawPacketsForwarded>0&&RawRepliesMapped>0&&OwnedAdapterRemoved;
    public bool FullCommunicationSharingReady=>false;
    public bool DefaultRouteChanged=>false;
    public bool OtherInterfaceDnsChanged=>false;
    public int TransportSocketSends=>0;
}

public static class WintunTcpProbe
{
    public static async Task<WintunTcpProbeResult> RunAsync(VerifiedRawLink link,IPAddress destination,string host,string dll,
        CancellationToken cancellation,Action<object>? observe=null)
    {
        link.EnsureOwned();
        using var reserved=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){ExclusiveAddressUse=true};
        reserved.Bind(new IPEndPoint(link.Source,0));
        ushort mappedPort=checked((ushort)((IPEndPoint)reserved.LocalEndPoint!).Port);
        using var capture=NpcapSession.Open(link.InterfaceId,$"tcp and src host {destination} and dst host {link.Source} and src port 443 and dst port {mappedPort}");
        WintunAdapter? tun=null;bool removed=false,sourceMatches=false,tlsVerified=false;int status=0,forwarded=0,mapped=0;uint index=0;
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellation);budget.CancelAfter(TimeSpan.FromSeconds(35));Task? application=null;
        try
        {
            tun=WintunAdapter.CreateTemporary(dll,destination);index=tun.InterfaceIndex;
            observe?.Invoke(new{kind="WintunTcpAdapterConfigured",interfaceIndex=index,controlledRouteCount=1,defaultRouteChanged=false,dnsChanged=false});
            while(!tun.IsReady()){link.EnsureOwned();await Task.Delay(100,budget.Token);}
            var nat=new ProbeFlowMapping(tun.Address,link.Source,destination,mappedPort,ProbeProtocol.TcpTls);
            async Task Query()
            {
                using var client=new TcpClient(AddressFamily.InterNetwork);
                await client.ConnectAsync(destination,443,budget.Token);
                sourceMatches=((IPEndPoint)client.Client.LocalEndPoint!).Address.Equals(tun.Address);
                if(!sourceMatches)throw new IOException("Ordinary HTTPS application did not select Wintun.");
                using var tls=new SslStream(client.GetStream(),leaveInnerStreamOpen:false);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=host},budget.Token);tlsVerified=true;
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: HWCommShare-RawPathCheck\r\n\r\n"),budget.Token);
                byte[] reply=new byte[4096];int size=0;
                while(size<reply.Length)
                {
                    int n=await tls.ReadAsync(reply.AsMemory(size),budget.Token);if(n==0)break;size+=n;
                    if(Encoding.ASCII.GetString(reply,0,size).Contains("\r\n",StringComparison.Ordinal))break;
                }
                string first=Encoding.ASCII.GetString(reply,0,size).Split("\r\n",StringSplitOptions.None)[0];string[] parts=first.Split(' ');
                if(parts.Length<2||!parts[0].StartsWith("HTTP/",StringComparison.Ordinal)||!int.TryParse(parts[1],out status)||status is <200 or >399)
                    throw new IOException("Controlled HTTPS did not return a successful HTTP header.");
            }
            application=Query();var watch=Stopwatch.StartNew();
            while(!application.IsCompleted)
            {
                budget.Token.ThrowIfCancellationRequested();link.EnsureOwned();
                for(int i=0;i<64;i++)
                {
                    byte[]? packet=tun.Read();if(packet is null)break;
                    byte[]? translated=nat.Outbound(packet);if(translated is null)continue;
                    capture.Send(PacketCodec.EthernetIpv4(translated,link.OwnMac,link.PeerMac));forwarded++;
                }
                for(int i=0;i<64;i++)
                {
                    byte[]? frame=capture.Read();if(frame is null)break;
                    if(frame.Length<14||!frame.AsSpan(0,6).SequenceEqual(link.OwnMac)||!frame.AsSpan(6,6).SequenceEqual(link.PeerMac))continue;
                    byte[]? packet=PacketCodec.ExtractIpv4(frame);if(packet is null)continue;
                    byte[]? translated=nat.Inbound(packet);if(translated is null)continue;
                    tun.Write(translated);mapped++;
                }
                if(watch.Elapsed>TimeSpan.FromSeconds(20))throw new TimeoutException("Controlled Wintun HTTPS timed out.");
                await Task.Delay(2,budget.Token);
            }
            await application;
        }
        finally
        {
            budget.Cancel();if(application is not null){try{await application;}catch{}}
            if(tun is not null)
            {
                tun.Dispose();for(int i=0;i<30&&tun.StillPresent();i++)await Task.Delay(100);removed=!tun.StillPresent();
                observe?.Invoke(new{kind="WintunTcpAdapterCleanup",removed,interfaceIndex=index,forwarded,mapped,tlsVerified,status});
                if(!removed)throw new IOException("The temporary TCP test adapter remained after cleanup.");
            }
        }
        return new(tlsVerified,status,sourceMatches,forwarded,mapped,removed,index);
    }
}
