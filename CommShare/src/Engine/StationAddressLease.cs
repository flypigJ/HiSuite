using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using HwCommShare.Independent;

// One negotiated GC address, non-persistent with a finite lifetime. Never sets DHCP, DNS or a default route.
internal sealed class StationAddressLease : IDisposable
{
    [StructLayout(LayoutKind.Explicit,Size=80)]private struct Row
    {
        [FieldOffset(0)]public ushort Family;[FieldOffset(4)]public uint V4;[FieldOffset(32)]public ulong Luid;[FieldOffset(40)]public uint Index;
        [FieldOffset(44)]public int PrefixOrigin;[FieldOffset(48)]public int SuffixOrigin;[FieldOffset(52)]public uint Valid;[FieldOffset(56)]public uint Preferred;
        [FieldOffset(60)]public byte PrefixLength;[FieldOffset(61)]public byte SkipAsSource;[FieldOffset(64)]public int Dad;[FieldOffset(68)]public uint Scope;[FieldOffset(72)]public long CreatedAt;
    }
    private int lifetimeSeconds;private Row row;private bool originalDhcp,dhcpAfterCreate,created,cleanupVerified;private uint cleanupError;private int disposed;
    internal static void ValidatePair(IPAddress client,IPAddress owner)
    {
        byte[] a=client.GetAddressBytes(),b=owner.GetAddressBytes();
        bool Private(byte[] value)=>value.Length==4&&(value[0]==10||value[0]==172&&value[1] is >=16 and <=31||value[0]==192&&value[1]==168);
        if(!Private(a)||!Private(b)||!a.Take(3).SequenceEqual(b.Take(3))||a[3] is 0 or 255||b[3] is 0 or 255||client.Equals(owner))throw new ArgumentException("Distinct negotiated private /24 group addresses required.");
    }
    internal static StationAddressLease Create(Guid id,string expectedMac,int frequency,IPAddress client,IPAddress owner,int lifetimeSeconds)
    {
        if(lifetimeSeconds is <30 or >75)throw new ArgumentOutOfRangeException(nameof(lifetimeSeconds));ValidatePair(client,owner);var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);
        if(nic.OperationalStatus!=OperationalStatus.Up||nic.NetworkInterfaceType!=NetworkInterfaceType.Wireless80211||nic.Description.Contains("Wi-Fi Direct",StringComparison.Ordinal)||!Convert.ToHexString(nic.GetPhysicalAddress().GetAddressBytes()).Equals(expectedMac.Replace(":",""),StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Station interface identity differs from the authenticated request.");
        var channel=NativeWlanReadOnly.Channel(nic.Id);if(channel.Error!=0||channel.Value is not uint value||WifiDirectGoCodec.Frequency(value)!=frequency)throw new InvalidOperationException("Station channel differs from the authenticated GO offer.");
        if(NetworkInterface.GetAllNetworkInterfaces().Any(x=>x.Id!=nic.Id&&x.OperationalStatus==OperationalStatus.Up&&x.GetIPProperties().UnicastAddresses.Any(y=>y.Address.GetAddressBytes().Length==4&&y.Address.GetAddressBytes().Take(3).SequenceEqual(client.GetAddressBytes().Take(3)))))throw new InvalidOperationException("Group subnet conflicts with another active interface.");
        uint status=ConvertInterfaceGuidToLuid(ref id,out ulong luid);if(status!=0)throw new Win32Exception((int)status);
        var lease=new StationAddressLease{lifetimeSeconds=lifetimeSeconds,originalDhcp=nic.GetIPProperties().GetIPv4Properties().IsDhcpEnabled};InitializeUnicastIpAddressEntry(out lease.row);lease.row.Family=2;lease.row.V4=BinaryPrimitives.ReadUInt32LittleEndian(client.GetAddressBytes());lease.row.Luid=luid;lease.row.Index=(uint)nic.GetIPProperties().GetIPv4Properties().Index;
        lease.row.PrefixOrigin=1;lease.row.SuffixOrigin=1;lease.row.PrefixLength=24;lease.row.Valid=(uint)lifetimeSeconds;lease.row.Preferred=(uint)lifetimeSeconds;lease.row.Dad=0;lease.row.SkipAsSource=0;
        var query=lease.row;status=GetUnicastIpAddressEntry(ref query);
        if(status==0){if(query.PrefixLength!=24||query.Dad!=4)throw new InvalidOperationException("Existing station source is not a preferred group address.");lease.dhcpAfterCreate=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id).GetIPProperties().GetIPv4Properties().IsDhcpEnabled;lease.cleanupVerified=true;return lease;}
        if(status!=1168)throw new Win32Exception((int)status);
        try
        {
            status=CreateUnicastIpAddressEntry(ref lease.row);if(status!=0)throw new Win32Exception((int)status);lease.created=true;
            query=lease.row;status=GetUnicastIpAddressEntry(ref query);if(status!=0)throw new Win32Exception((int)status);lease.row.CreatedAt=query.CreatedAt;lease.dhcpAfterCreate=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var guid)&&guid==id).GetIPProperties().GetIPv4Properties().IsDhcpEnabled;return lease;
        }
        catch{lease.Dispose();throw;}
    }
    internal async Task WaitPreferredAsync(CancellationToken token)
    {
        using var wait=CancellationTokenSource.CreateLinkedTokenSource(token);wait.CancelAfter(TimeSpan.FromSeconds(5));
        while(true){wait.Token.ThrowIfCancellationRequested();var query=row;uint error=GetUnicastIpAddressEntry(ref query);if(error!=0)throw new Win32Exception((int)error);if(query.Dad==4)return;if(query.Dad!=1)throw new InvalidOperationException("Station address duplicate detection did not succeed.");await Task.Delay(250,wait.Token);}
    }
    internal object Metadata()=>new{addressCreated=created,dhcpUnchangedAfterCreate=dhcpAfterCreate==originalDhcp,cleanupVerified,cleanupError,addressLifetimeSeconds=lifetimeSeconds,dhcpWritten=false,dnsWritten=false,defaultRouteWritten=false,persistentStateWritten=false};
    public void Dispose()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0||!created)return;var query=row;uint status=GetUnicastIpAddressEntry(ref query);
        if(status==1168){cleanupVerified=true;return;}
        if(status!=0){cleanupError=status;return;}
        if(row.CreatedAt==0||query.CreatedAt!=row.CreatedAt||query.PrefixOrigin!=1||query.SuffixOrigin!=1||query.PrefixLength!=24){cleanupError=13;return;}
        status=DeleteUnicastIpAddressEntry(ref query);if(status!=0&&status!=1168){cleanupError=status;return;}
        query=row;status=GetUnicastIpAddressEntry(ref query);cleanupVerified=status==1168;if(!cleanupVerified)cleanupError=status==0?13:status;
    }
    internal static int SelfTest()
    {
        if(Marshal.SizeOf<Row>()!=80||Marshal.OffsetOf<Row>(nameof(Row.CreatedAt)).ToInt32()!=72)throw new Exception("Unexpected unicast address ABI.");
        ValidatePair(IPAddress.Parse("192.168.49.2"),IPAddress.Parse("192.168.49.1"));
        void Reject(string client,string owner){try{ValidatePair(IPAddress.Parse(client),IPAddress.Parse(owner));}catch(ArgumentException){return;}throw new Exception("Unsafe negotiated address pair accepted.");}
        Reject("1.2.3.4","1.2.3.1");Reject("192.168.49.2","192.168.48.1");Reject("192.168.49.1","192.168.49.1");Reject("192.168.49.255","192.168.49.1");return 6;
    }
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint ConvertInterfaceGuidToLuid(ref Guid guid,out ulong luid);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern void InitializeUnicastIpAddressEntry(out Row row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint CreateUnicastIpAddressEntry(ref Row row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetUnicastIpAddressEntry(ref Row row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint DeleteUnicastIpAddressEntry(ref Row row);
}
