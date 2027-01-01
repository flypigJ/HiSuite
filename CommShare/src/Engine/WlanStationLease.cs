using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Windows.Networking.Connectivity;

// Temporary, in-memory WLAN profile. Reads no protected host BSSID, password, scans or location.
internal sealed class WlanStationLease : IAsyncDisposable
{
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]private struct ConnectionParameters
    {public int Mode;[MarshalAs(UnmanagedType.LPWStr)]public string Profile;public IntPtr Ssid;public IntPtr Bssids;public int BssType;public uint Flags;}
    [StructLayout(LayoutKind.Explicit,Size=40)]private struct Notification
    {[FieldOffset(0)]public uint Source;[FieldOffset(4)]public uint Code;[FieldOffset(8)]public Guid Interface;[FieldOffset(24)]public uint Size;[FieldOffset(32)]public IntPtr Data;}
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]private delegate void NotificationCallback(IntPtr data,IntPtr context);
    internal sealed record ConnectionState(int State,int Mode,string Profile,string Ssid,uint Reason,bool Secure);
    private sealed record AllowedProfile(string Profile,string Ssid,bool Saved,string Connectivity);
    private readonly int restoreSeconds;private readonly Action<string> progress;private readonly object logGate=new();private readonly Guid id;private readonly string originalProfile,originalSsid,targetSsid;
    private readonly string temporaryProfile="HWCommShare-"+Guid.NewGuid().ToString("N");private readonly IntPtr handle;private readonly NotificationCallback callback;
    private readonly bool originalDhcp;private readonly string[] originalDns;private bool dhcpRestoreVerified,dnsRestoreVerified;private ConnectionState current=new(0,-1,"","",0,false);private Timer? safety;private int restoreRequested,disposed;private bool restoreVerified,externalChange,callbackInvalid;private uint restoreError;internal bool ConnectRequested{get;private set;}
    private WlanStationLease(Guid id,string targetSsid,int restoreSeconds,Action<string> progress)
    {
        if(restoreSeconds is <20 or >60)throw new ArgumentOutOfRangeException(nameof(restoreSeconds));this.restoreSeconds=restoreSeconds;this.id=id;this.targetSsid=targetSsid;this.progress=progress;Emit("OpeningWlanHandle");uint error=WlanOpenHandle(2,IntPtr.Zero,out _,out handle);if(error!=0)throw new Win32Exception((int)error);
        callback=OnNotification;
        try
        {
            Emit("ReadingAllowedOriginalProfile");var original=ReadAllowedProfile(handle,id)??throw new InvalidOperationException("No unique active WLAN profile.");
            if(!original.Saved)throw new InvalidOperationException("A saved original WLAN profile is required for restoration.");
            originalProfile=original.Profile;originalSsid=original.Ssid;var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);originalDhcp=nic.GetIPProperties().GetIPv4Properties().IsDhcpEnabled;originalDns=nic.GetIPProperties().DnsAddresses.Where(x=>x.AddressFamily==AddressFamily.InterNetwork).Select(x=>x.ToString()).OrderBy(x=>x).ToArray();current=new(1,0,originalProfile,originalSsid,0,false);Emit("ReadAllowedOriginalProfile");
            error=WlanRegisterNotification(handle,8,true,callback,IntPtr.Zero,IntPtr.Zero,out _);if(error!=0)throw new Win32Exception((int)error);Emit("RegisteredAcmNotificationsOnly");
        }
        catch{WlanCloseHandle(handle,IntPtr.Zero);throw;}
    }
    private void Emit(string phase){lock(logGate)progress(phase);}
    private ConnectionState Current()=>Volatile.Read(ref current);

    internal sealed record RecoveryProfile(Guid Adapter, string Name);

    internal static RecoveryProfile? CaptureRecoveryProfile()
    {
        uint error = WlanOpenHandle(2, IntPtr.Zero, out _, out IntPtr wlan);
        if (error != 0) return null;
        try
        {
            var active = NetworkInterface.GetAllNetworkInterfaces().Where(nic =>
                nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                nic.OperationalStatus == OperationalStatus.Up).ToArray();
            if (active.Length != 1 || !Guid.TryParse(active[0].Id, out Guid id)) return null;
            return ReadAllowedProfile(wlan, id) is { Saved: true } profile ? new(id, profile.Profile) : null;
        }
        finally { WlanCloseHandle(wlan, IntPtr.Zero); }
    }

    internal static async Task<string> RecoverAsync(RecoveryProfile? profile)
    {
        if (profile is null) return "no-saved-profile";
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
            Guid.TryParse(n.Id, out Guid id) && id == profile.Adapter);
        if (nic?.OperationalStatus != OperationalStatus.Down) return "not-disconnected";

        uint error = WlanOpenHandle(2, IntPtr.Zero, out _, out IntPtr wlan);
        if (error != 0) return $"wlan-{error}";
        try
        {
            var request = new ConnectionParameters { Mode = 0, Profile = profile.Name, BssType = 1 };
            error = WlanConnect(wlan, profile.Adapter, ref request, IntPtr.Zero);
            if (error != 0) return $"wlan-{error}";
            for (int i = 0; i < 40; i++)
            {
                if (ReadAllowedProfile(wlan, profile.Adapter)?.Profile == profile.Name) return "restored";
                await Task.Delay(500);
            }
            return "restore-timeout";
        }
        finally { WlanCloseHandle(wlan, IntPtr.Zero); }
    }
    private static AllowedProfile? ReadAllowedProfile(IntPtr handle,Guid id)
    {
        var profiles=NetworkInformation.GetConnectionProfiles().Where(x=>x.IsWlanConnectionProfile&&x.NetworkAdapter?.NetworkAdapterId==id&&x.GetNetworkConnectivityLevel()!=NetworkConnectivityLevel.None).ToArray();
        if(profiles.Length!=1)return null;
        string profile=profiles[0].ProfileName,ssid=profiles[0].WlanConnectionProfileDetails.GetConnectedSsid();
        if(profile.Length is <1 or >255||Encoding.UTF8.GetByteCount(ssid) is <1 or >32)throw new InvalidDataException("Invalid allowed WLAN profile observation.");
        uint error=WlanGetProfileList(handle,id,IntPtr.Zero,out IntPtr list);if(error!=0)throw new Win32Exception((int)error);
        try
        {
            int count=Marshal.ReadInt32(list);if(count is <0 or >1024)throw new InvalidDataException("Invalid saved WLAN profile count.");bool found=false;
            for(int i=0;i<count;i++){string candidate=Marshal.PtrToStringUni(IntPtr.Add(list,8+i*516),256)!.Split('\0')[0];found|=candidate==profile;}
            return new(profile,ssid,found,profiles[0].GetNetworkConnectivityLevel().ToString());
        }
        finally{WlanFreeMemory(list);}
    }
    internal static object InspectAllowedProfile(Guid id)
    {
        uint error=WlanOpenHandle(2,IntPtr.Zero,out _,out IntPtr handle);if(error!=0)throw new Win32Exception((int)error);
        try{var profile=ReadAllowedProfile(handle,id);return new{matchingProfileCount=profile is null?0:1,profileNamePresent=profile is not null,ssidPresent=profile is not null,profileNameMatchesSsid=profile?.Profile==profile?.Ssid,savedProfileConfirmed=profile?.Saved==true,connectivity=profile?.Connectivity,networkChanged=false,bssidRead=false};}
        finally{WlanCloseHandle(handle,IntPtr.Zero);}
    }
    // Explicit historical access diagnostic only. Never called by the station connection path.
    internal static object InspectCurrent(Guid id,Action<string> progress)
    {
        progress("OpeningReadOnlyWlanHandle");uint error=WlanOpenHandle(2,IntPtr.Zero,out _,out IntPtr handle);if(error!=0)throw new Win32Exception((int)error);IntPtr data=IntPtr.Zero;
        try{progress("QueryingRestrictedCurrentConnection");error=WlanQueryInterface(handle,id,7,IntPtr.Zero,out _,out data,out _);progress("QueriedRestrictedCurrentConnection");return new{nativeError=error,protectedQuerySucceeded=error==0,networkChanged=false};}
        finally{if(data!=IntPtr.Zero)WlanFreeMemory(data);WlanCloseHandle(handle,IntPtr.Zero);progress("ClosedReadOnlyWlanHandle");}
    }
    internal static ConnectionState ParseConnection(ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length<568)throw new InvalidDataException("Truncated WLAN connection notification.");
        var profileBytes=bytes.Slice(4,512);string text=Encoding.Unicode.GetString(profileBytes);int terminator=text.IndexOf('\0');if(terminator<0)throw new InvalidDataException("Unterminated WLAN profile name.");
        int length=BinaryPrimitives.ReadInt32LittleEndian(bytes[516..]);if(length is <0 or >32)throw new InvalidDataException("Invalid WLAN SSID length.");
        string ssid=new UTF8Encoding(false,true).GetString(bytes.Slice(520,length));uint reason=BinaryPrimitives.ReadUInt32LittleEndian(bytes[560..]);
        return new(reason==0?1:0,BinaryPrimitives.ReadInt32LittleEndian(bytes),text[..terminator],ssid,reason,BinaryPrimitives.ReadInt32LittleEndian(bytes[556..])!=0);
    }
    private void OnNotification(IntPtr pointer,IntPtr context)
    {
        try
        {
            var notification=Marshal.PtrToStructure<Notification>(pointer);if(notification.Source!=8||notification.Interface!=id)return;
            if(notification.Code is not(9 or 10 or 11 or 20 or 21))return;
            if(notification.Size<568||notification.Data==IntPtr.Zero)throw new InvalidDataException("Invalid ACM connection payload.");
            byte[] bytes=new byte[568];Marshal.Copy(notification.Data,bytes,0,bytes.Length);var next=ParseConnection(bytes);
            if(notification.Code!=10)next=next with{State=0};Volatile.Write(ref current,next);
        }
        catch{callbackInvalid=true;Volatile.Write(ref current,new(0,-1,"","",13,false));}
    }
    // A helper may witness only the expected ACM association, never query protected BSSID data.
    internal sealed class Witness : IDisposable
    {
        private readonly Guid id;private readonly string ssidHash;private readonly IntPtr handle;private readonly NotificationCallback callback;private ConnectionState current=new(0,-1,"","",0,false);
        internal Witness(Guid id,string ssidHash)
        {
            if(ssidHash.Length!=64||!ssidHash.All(char.IsAsciiHexDigit))throw new ArgumentException("Expected SSID digest required.");this.id=id;this.ssidHash=ssidHash;
            uint error=WlanOpenHandle(2,IntPtr.Zero,out _,out handle);if(error!=0)throw new Win32Exception((int)error);callback=Observe;
            error=WlanRegisterNotification(handle,8,true,callback,IntPtr.Zero,IntPtr.Zero,out _);if(error!=0){WlanCloseHandle(handle,IntPtr.Zero);throw new Win32Exception((int)error);}
        }
        internal bool MatchesTarget
        {
            get{var state=Volatile.Read(ref current);return state.State==1&&state.Reason==0&&state.Secure&&Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(state.Ssid))).Equals(ssidHash,StringComparison.OrdinalIgnoreCase);}
        }
        private void Observe(IntPtr pointer,IntPtr context)
        {
            try
            {
                var notification=Marshal.PtrToStructure<Notification>(pointer);if(notification.Source!=8||notification.Interface!=id||notification.Code is not(9 or 10 or 11 or 20 or 21))return;
                if(notification.Size<568||notification.Data==IntPtr.Zero)throw new InvalidDataException("Invalid ACM witness payload.");byte[] bytes=new byte[568];Marshal.Copy(notification.Data,bytes,0,bytes.Length);var next=ParseConnection(bytes);if(notification.Code!=10)next=next with{State=0};Volatile.Write(ref current,next);
            }
            catch{Volatile.Write(ref current,new(0,-1,"","",13,false));}
        }
        public void Dispose(){WlanCloseHandle(handle,IntPtr.Zero);GC.KeepAlive(callback);}
    }
    internal static byte[] BssidConstraint(string bssid)
    {
        if(bssid.Length!=17||bssid.Split(':').Any(x=>x.Length!=2||!x.All(char.IsAsciiHexDigit)))throw new ArgumentException("Invalid authenticated BSSID.");
        byte[] mac=bssid.Split(':').Select(x=>Convert.ToByte(x,16)).ToArray();if((mac[0]&1)!=0||mac.All(x=>x==0))throw new ArgumentException("Invalid authenticated BSSID.");
        byte[] bytes=new byte[20];bytes[0]=0x80;bytes[1]=1;BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2),20);BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4),1);BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8),1);mac.CopyTo(bytes,12);return bytes;
    }
    internal static string ProfileXml(string name,PeerGoProbe.Offer offer)
    {
        string Escape(string text)=>SecurityElement.Escape(text)!;
        return $"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>{Escape(name)}</name><SSIDConfig><SSID><hex>{Convert.ToHexString(Encoding.UTF8.GetBytes(offer.Ssid))}</hex></SSID><nonBroadcast>false</nonBroadcast></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{Escape(offer.Passphrase)}</keyMaterial></sharedKey></security></MSM></WLANProfile>";
    }
    private uint Connect(int mode,string profile,string? bssid=null)
    {
        Emit(mode==1?"ConnectingTemporaryWlan":"RestoringOriginalWlan");IntPtr desired=IntPtr.Zero;
        try
        {
            if(bssid is not null){byte[] bytes=BssidConstraint(bssid);desired=Marshal.AllocHGlobal(bytes.Length);Marshal.Copy(bytes,0,desired,bytes.Length);}
            var parameters=new ConnectionParameters{Mode=mode,Profile=profile,BssType=1,Bssids=desired};uint result=WlanConnect(handle,id,ref parameters,IntPtr.Zero);Emit(mode==1?"TemporaryWlanConnectReturned":"OriginalWlanRestoreReturned");return result;
        }
        finally{if(desired!=IntPtr.Zero)Marshal.FreeHGlobal(desired);}
    }
    internal static async Task<WlanStationLease> JoinAsync(Guid id,PeerGoProbe.Offer offer,int restoreSeconds,Action<string> progress,CancellationToken token)
    {
        var lease=new WlanStationLease(id,offer.Ssid,restoreSeconds,progress);
        try
        {
            lease.safety=new Timer(_=>lease.Restore(),null,TimeSpan.FromSeconds(restoreSeconds),Timeout.InfiniteTimeSpan);
            uint error=lease.Connect(1,ProfileXml(lease.temporaryProfile,offer),offer.Bssid);if(error!=0)throw new Win32Exception((int)error);lease.ConnectRequested=true;
            using var wait=CancellationTokenSource.CreateLinkedTokenSource(token);wait.CancelAfter(TimeSpan.FromSeconds(12));
            while(true)
            {
                wait.Token.ThrowIfCancellationRequested();var current=lease.Current();
                if(current.Profile==lease.temporaryProfile&&current.Reason!=0)throw new Win32Exception((int)current.Reason);
                if(current.State==1&&current.Profile==lease.temporaryProfile&&current.Ssid==offer.Ssid&&current.Secure)return lease;
                await Task.Delay(100,wait.Token);
            }
        }
        catch(Exception e){await lease.DisposeAsync();e.Data["WlanLease"]=lease.Metadata();throw;}
    }
    private void Restore()
    {
        if(Interlocked.Exchange(ref restoreRequested,1)!=0)return;
        try
        {
            var current=Current();if(current.State==1&&current.Profile!=temporaryProfile&&current.Ssid!=targetSsid&&current.Profile!=originalProfile){externalChange=true;return;}
            restoreError=Connect(0,originalProfile);
        }
        catch(Exception e){restoreError=e is Win32Exception native?(uint)native.NativeErrorCode:13;}
    }
    internal async Task<object> InspectAsync(PeerGoProbe.Offer offer,bool probePeerTcp,CancellationToken token)
    {
        using var wait=CancellationTokenSource.CreateLinkedTokenSource(token);wait.CancelAfter(TimeSpan.FromSeconds(6));IPAddress[] ips=[];
        try
        {
            do
            {
                ips=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id).GetIPProperties().UnicastAddresses.Where(x=>x.Address.AddressFamily==AddressFamily.InterNetwork&&x.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred&&!x.Address.GetAddressBytes().Take(2).SequenceEqual(new byte[]{169,254})).Select(x=>x.Address).ToArray();
                if(ips.Any(ip=>ip.GetAddressBytes().Take(3).SequenceEqual(offer.OwnerIp.GetAddressBytes().Take(3))))break;await Task.Delay(100,wait.Token);
            }while(!wait.IsCancellationRequested);
        }
        catch(OperationCanceledException)when(!token.IsCancellationRequested){}
        bool onSubnet=ips.Any(ip=>ip.GetAddressBytes().Take(3).SequenceEqual(offer.OwnerIp.GetAddressBytes().Take(3)));bool peerTcp=false,peerSourceMatches=false,peerUsesNegotiatedClient=false,defaultSourceMatches=false,defaultSourceOnGroup=false;int? peerError=null,defaultError=null;
        if(onSubnet)
        {
            if(probePeerTcp)
            {
                using var tcp=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(2));
                try{await tcp.ConnectAsync(new IPEndPoint(offer.OwnerIp,offer.AuthPort),deadline.Token);peerTcp=true;peerUsesNegotiatedClient=(tcp.LocalEndPoint as IPEndPoint)?.Address.Equals(offer.ClientIp)==true;peerSourceMatches=(tcp.LocalEndPoint as IPEndPoint)?.Address is IPAddress local&&ips.Contains(local)&&local.GetAddressBytes().Take(3).SequenceEqual(offer.OwnerIp.GetAddressBytes().Take(3));}catch(SocketException e){peerError=e.NativeErrorCode;}catch(OperationCanceledException){peerError=10060;}
            }
            using var udp=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);try{udp.Connect(new IPEndPoint(IPAddress.Parse("1.1.1.1"),53));defaultSourceMatches=(udp.LocalEndPoint as IPEndPoint)?.Address.Equals(offer.ClientIp)==true;defaultSourceOnGroup=(udp.LocalEndPoint as IPEndPoint)?.Address is IPAddress local&&ips.Contains(local)&&local.GetAddressBytes().Take(3).SequenceEqual(offer.OwnerIp.GetAddressBytes().Take(3));}catch(SocketException e){defaultError=e.NativeErrorCode;}
        }
        return new{associated=Current().State==1&&Current().Profile==temporaryProfile,negotiatedClientAddressAssigned=ips.Contains(offer.ClientIp),ipv4AddressCount=ips.Length,addressInPeerSubnet=onSubnet,peerTcpProbePerformed=probePeerTcp,unboundPeerTcpConnected=peerTcp,peerSourceMatches,peerUsesNegotiatedClient,peerError,unboundDefaultSourceOnGroup=defaultSourceOnGroup,unboundDefaultSourceMatches=defaultSourceMatches,defaultError,noInternetTrafficSent=true,ipv4SettingsWritten=false,bssidRead=false,authenticatedBssidInputConstrained=true};
    }
    internal bool IsAssociated=>Current().State==1&&Current().Profile==temporaryProfile&&Current().Ssid==targetSsid;
    internal object PrivateSnapshot()
    {
        var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);
        return new{originalProfile,originalSsid,originalDhcp,originalDns,ipv4=nic.GetIPProperties().UnicastAddresses.Where(x=>x.Address.AddressFamily==AddressFamily.InterNetwork).Select(x=>new{address=x.Address.ToString(),prefix=x.PrefixLength,dad=x.DuplicateAddressDetectionState.ToString()}).ToArray(),currentDns=nic.GetIPProperties().DnsAddresses.Select(x=>x.ToString()).ToArray()};
    }
    private void ReadRestoredSettings()
    {
        var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);dhcpRestoreVerified=nic.GetIPProperties().GetIPv4Properties().IsDhcpEnabled==originalDhcp;dnsRestoreVerified=nic.GetIPProperties().DnsAddresses.Where(x=>x.AddressFamily==AddressFamily.InterNetwork).Select(x=>x.ToString()).OrderBy(x=>x).SequenceEqual(originalDns);
    }
    internal object Metadata()=>new{ConnectRequested,restoreRequested=restoreRequested!=0,restoreVerified,restoreError,externalChange,callbackInvalid,dhcpRestoreVerified,dnsRestoreVerified,safetyRestoreSeconds=restoreSeconds,savedProfileWritten=false,addressesWritten=false,dnsWritten=false,routesWritten=false,bssidRead=false,notificationSource="ACM only"};
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        if(safety is not null)await safety.DisposeAsync();Restore();
        try{for(int i=0;i<40&&!externalChange&&restoreError==0;i++){var current=Current();if(current.State==1&&current.Profile==originalProfile&&current.Ssid==originalSsid){restoreVerified=true;ReadRestoredSettings();if(dhcpRestoreVerified&&dnsRestoreVerified)break;}await Task.Delay(250);}}
        finally
        {
            try{ReadRestoredSettings();}catch{}
            WlanCloseHandle(handle,IntPtr.Zero);GC.KeepAlive(callback);
        }
    }
    internal static int SelfTest()
    {
        if(Marshal.SizeOf<ConnectionParameters>()!=40||Marshal.OffsetOf<ConnectionParameters>(nameof(ConnectionParameters.Profile)).ToInt32()!=8||Marshal.SizeOf<Notification>()!=40)throw new Exception("Unexpected WLAN ABI.");
        var offer=new PeerGoProbe.Offer("DIRECT-<test>","02:00:00:00:00:01","02:00:00:00:00:02","sample<&pass",5220,IPAddress.Parse("192.0.2.1"),IPAddress.Parse("192.0.2.2"),32123);
        var xml=System.Xml.Linq.XDocument.Parse(ProfileXml("temporary",offer));var ns=xml.Root!.Name.Namespace;
        if(xml.Root.Element(ns+"connectionMode")!.Value!="manual"||xml.Descendants(ns+"keyMaterial").Single().Value!=offer.Passphrase||xml.Descendants(ns+"hex").Single().Value!=Convert.ToHexString(Encoding.UTF8.GetBytes(offer.Ssid)))throw new Exception("WLAN profile encoding failed.");
        byte[] list=BssidConstraint(offer.Bssid);if(list.Length!=20||list[0]!=0x80||BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(4))!=1||list[17]!=2)throw new Exception("Authenticated BSSID input encoding failed.");
        byte[] payload=new byte[568];BinaryPrimitives.WriteInt32LittleEndian(payload,1);Encoding.Unicode.GetBytes("temporary").CopyTo(payload,4);Encoding.UTF8.GetBytes(offer.Ssid).CopyTo(payload,520);BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(516),Encoding.UTF8.GetByteCount(offer.Ssid));BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(556),1);
        var parsed=ParseConnection(payload);if(parsed.State!=1||parsed.Profile!="temporary"||parsed.Ssid!=offer.Ssid||!parsed.Secure)throw new Exception("ACM notification parsing failed.");
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(560),123);if(ParseConnection(payload).State!=0)throw new Exception("Failed association marked connected.");
        bool rejected=false;try{ParseConnection(payload.AsSpan(0,567));}catch(InvalidDataException){rejected=true;}if(!rejected)throw new Exception("Truncated ACM payload accepted.");return 6;
    }
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanOpenHandle(uint version,IntPtr reserved,out uint negotiated,out IntPtr handle);
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanCloseHandle(IntPtr handle,IntPtr reserved);
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanQueryInterface(IntPtr handle,in Guid id,uint opcode,IntPtr reserved,out uint size,out IntPtr data,out uint type);
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanGetProfileList(IntPtr handle,in Guid id,IntPtr reserved,out IntPtr list);
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanRegisterNotification(IntPtr handle,uint source,[MarshalAs(UnmanagedType.Bool)]bool ignoreDuplicates,NotificationCallback? callback,IntPtr context,IntPtr reserved,out uint previous);
    [DllImport("wlanapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern void WlanFreeMemory(IntPtr data);
    [DllImport("wlanapi.dll",ExactSpelling=true,CharSet=CharSet.Unicode)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint WlanConnect(IntPtr handle,in Guid id,ref ConnectionParameters parameters,IntPtr reserved);
}
