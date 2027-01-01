using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HwCommShare.Independent;

// Direct unbound DNS/TLS, no proxy, host routes, custom trust callback or source binding.
internal static class StationInternetProbe
{
    internal sealed record Result([property:System.Text.Json.Serialization.JsonPropertyName("defaultInternetVerified")]bool DefaultInternetVerified,[property:System.Text.Json.Serialization.JsonPropertyName("events")]IReadOnlyList<object> Events)
    {
        public bool sourceBindingUsed=>false;public bool proxyUsed=>false;public bool hostRoutesWritten=>false;public bool dnsSettingsWritten=>false;public bool phoneModemActivatedByThisProbe=>false;
    }
    private sealed record Route(int Index,IPAddress Source,int Prefix,bool GatewayMatches);
    private static Route ValidateRoute(Guid id,IPAddress owner,IPAddress destination,bool requireDefault)
    {
        var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);if(nic.OperationalStatus!=OperationalStatus.Up)throw new InvalidOperationException("Station is not live.");
        IntPtr to=Marshal.AllocHGlobal(28),route=Marshal.AllocHGlobal(104),source=Marshal.AllocHGlobal(28);
        try
        {
            Marshal.Copy(new byte[28],0,to,28);Marshal.WriteInt16(to,0,2);Marshal.Copy(destination.GetAddressBytes(),0,IntPtr.Add(to,4),4);
            uint status=GetBestRoute2(IntPtr.Zero,0,IntPtr.Zero,to,0,route,source);if(status!=0)throw new Win32Exception((int)status);
            byte[] ip=new byte[4],hop=new byte[4];Marshal.Copy(IntPtr.Add(source,4),ip,0,4);Marshal.Copy(IntPtr.Add(route,48),hop,0,4);var selected=new IPAddress(ip);
            bool assigned=nic.GetIPProperties().UnicastAddresses.Any(x=>x.Address.Equals(selected)&&x.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred);
            int index=Marshal.ReadInt32(route,8),prefix=Marshal.ReadByte(route,40);bool gateway=new IPAddress(hop).Equals(owner);bool onLink=hop.All(x=>x==0)&&destination.GetAddressBytes().Take(3).SequenceEqual(owner.GetAddressBytes().Take(3));
            if(index!=nic.GetIPProperties().GetIPv4Properties().Index||!assigned||!ip.Take(3).SequenceEqual(owner.GetAddressBytes().Take(3))||(!gateway&&!onLink)||requireDefault&&prefix!=0)throw new InvalidOperationException("Unbound traffic did not select the active phone station path.");
            return new(index,selected,prefix,gateway);
        }
        finally{Marshal.FreeHGlobal(to);Marshal.FreeHGlobal(route);Marshal.FreeHGlobal(source);}
    }
    private static void VerifySocket(Socket socket,Route route)
    {if((socket.LocalEndPoint as IPEndPoint)?.Address.Equals(route.Source)!=true)throw new InvalidOperationException("Unbound socket source differs from the verified station route.");}
    internal static async Task<Result> RunAsync(Guid id,PeerGoProbe.Offer offer,Func<bool> stillAssociated,CancellationToken token)
    {
        var events=new List<object>();bool passed=false;string stage="ReadCurrentDns";
        try
        {
            var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);var dns=nic.GetIPProperties().DnsAddresses.First(x=>x.AddressFamily==AddressFamily.InterNetwork);
            var destinations=new HashSet<IPAddress>();
            foreach(string hostname in new[]{"www.baidu.com","www.microsoft.com"})
            {
                if(!stillAssociated())throw new InvalidOperationException("Owned station association ended.");using var wait=CancellationTokenSource.CreateLinkedTokenSource(token);wait.CancelAfter(TimeSpan.FromSeconds(8));
                stage="ValidateDnsPath";var dnsRoute=ValidateRoute(id,offer.OwnerIp,dns,false);ushort transaction=BinaryPrimitives.ReadUInt16LittleEndian(RandomNumberGenerator.GetBytes(2));byte[] query=PhoneConnectivityProbe.CreateDnsQuery(hostname,transaction);
                stage="ConnectDnsSocket";using var udp=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);await udp.ConnectAsync(new IPEndPoint(dns,53),wait.Token);VerifySocket(udp,dnsRoute);await udp.SendAsync(query,SocketFlags.None,wait.Token);events.Add(new{kind="UnboundPhoneDnsQuerySent",hostname,dnsIsPhoneOwner=dns.Equals(offer.OwnerIp),sourceOnOwnedStation=true});stage="ReceiveDns";byte[] bytes=new byte[4096];int received=await udp.ReceiveAsync(bytes,SocketFlags.None,wait.Token);var answer=PhoneConnectivityProbe.ParseDns(bytes.AsSpan(0,received),transaction);
                events.Add(new{kind="UnboundPhoneDnsSucceeded",hostname,answerCount=answer.Addresses.Count,sourceOnOwnedStation=true});
                stage="ValidateDefaultPath";var target=answer.Addresses.FirstOrDefault(x=>!destinations.Contains(x))??throw new InvalidDataException("No independent default-route destination.");destinations.Add(target);var path=ValidateRoute(id,offer.OwnerIp,target,true);
                stage="ConnectTlsSocket";using var tcp=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);await tcp.ConnectAsync(new IPEndPoint(target,443),wait.Token);VerifySocket(tcp,path);
                stage="TlsHandshakeAndHttp";using var network=new NetworkStream(tcp,ownsSocket:false);using var tls=new SslStream(network);await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=hostname},wait.Token);
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\nUser-Agent: HWCommShare-ConnectivityCheck\r\n\r\n"),wait.Token);
                byte[] response=new byte[4096];int length=0;
                while(length<response.Length){int read=await tls.ReadAsync(response.AsMemory(length),wait.Token);if(read==0)break;length+=read;if(Encoding.ASCII.GetString(response,0,length).Contains("\r\n",StringComparison.Ordinal))break;}
                var parts=Encoding.ASCII.GetString(response,0,length).Split("\r\n",StringSplitOptions.None)[0].Split(' ');if(parts.Length<2||!parts[0].StartsWith("HTTP/",StringComparison.Ordinal)||!int.TryParse(parts[1],out int status)||status is <200 or >399)throw new InvalidDataException("No successful authenticated HTTP response.");
                if(!stillAssociated())throw new InvalidOperationException("Owned station ended during the Internet check.");events.Add(new{kind="UnboundDefaultTlsHttpSucceeded",hostname,status,protocol=tls.SslProtocol.ToString(),defaultPrefix=path.Prefix,gatewayIsAuthenticatedPhone=path.GatewayMatches,sourceOnOwnedStation=true});
            }
            passed=true;
        }
        catch(Exception error){events.Add(new{kind="StationInternetNotVerified",stage,associationStillActive=stillAssociated(),type=error.GetType().Name,method=error.TargetSite?.Name,nativeError=error is SocketException socket?socket.NativeErrorCode:error is Win32Exception native?native.NativeErrorCode:(int?)null});}
        return new(passed,events);
    }
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetBestRoute2(IntPtr luid,uint index,IntPtr source,IntPtr destination,uint options,IntPtr route,IntPtr bestSource);
}
