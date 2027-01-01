using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32;

namespace HwCommShare.Independent;

/// <summary>Explicit IPv4 Internet promotion only on the owned P2P interface, with DNS/metric snapshots and route rollback.</summary>
public sealed class OwnedP2pInternetLease : IDisposable
{
    private readonly AssignedP2pSource source;private readonly string[] originalDns;private readonly bool automaticDns,automaticMetric;private readonly uint originalMetric;
    private OwnedP2pRouteLease.CompetingDefaultLease? competing;
    private readonly List<string> errors=new();private OwnedP2pRouteLease? routes;private object? appliedSourcePolicy;private bool settingsMayHaveChanged,dnsRestored,metricRestored;private int disposed;
    private OwnedP2pInternetLease(AssignedP2pSource source)
    {
        this.source=source;ValidateIdentity();
        originalDns=ReadStaticDns();automaticDns=originalDns.Length==0;
        string json=WindowsNetworkCommand.Run($"Get-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {{ [pscustomobject]@{{ Metric=[uint32]$_.InterfaceMetric; Automatic=$_.AutomaticMetric.ToString() }} }} | ConvertTo-Json -Compress");
        using var info=JsonDocument.Parse(json);originalMetric=info.RootElement.GetProperty("Metric").GetUInt32();automaticMetric=info.RootElement.GetProperty("Automatic").GetString()=="Enabled";
    }
    private string[] ReadStaticDns()
    {
        string path=string.Join("\\",new[]{"SYSTEM","CurrentControlSet","Services","Tcpip","Parameters","Interfaces",source.InterfaceId.ToString("B")});
        using var registry=Registry.LocalMachine.OpenSubKey(path)??throw new IOException("Owned interface DNS settings are unavailable.");
        string current=registry.GetValue("NameServer") as string??"";
        return current.Split(new[]{' ',','},StringSplitOptions.RemoveEmptyEntries).Select(x=>IPAddress.Parse(x).ToString()).ToArray();
    }
    private void ValidateIdentity(bool restoring = false)
    {
        // Windows can drop the address and WLAN role before DNS/metric rollback.
        // Restore only the exact adapter we changed, including its original IPv4 index.
        var nic = restoring
            ? NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => Guid.TryParse(n.Id, out var id) && id == source.InterfaceId)
            : WifiDirectInterface.FindAssigned(source.InterfaceId, source.Address);
        if (nic is null || nic.Description != source.AdapterDescription || !nic.Supports(NetworkInterfaceComponent.IPv4) ||
            nic.GetIPProperties().GetIPv4Properties().Index != source.InterfaceIndex)
            throw new InvalidOperationException("Owned P2P interface identity changed.");
    }
    internal static bool NativeDefaultRoutesDisabled(int index)
    {
        IntPtr row=Marshal.AllocHGlobal(168);
        try{InitializeIpInterfaceEntry(row);Marshal.WriteInt16(row,0,2);Marshal.WriteInt32(row,16,index);uint status=GetIpInterfaceEntry(row);if(status!=0)throw new Win32Exception((int)status);return Marshal.ReadByte(row,166)!=0;}
        finally{Marshal.FreeHGlobal(row);}
    }
    public static object InspectNativeAdapter(AssignedP2pSource source)
    {
        IntPtr row=Marshal.AllocHGlobal(1352);
        try
        {
            Marshal.Copy(new byte[1352],0,row,1352);Marshal.WriteInt32(row,8,source.InterfaceIndex);uint status=GetIfEntry2(row);if(status!=0)throw new Win32Exception((int)status);
            byte flags=Marshal.ReadByte(row,1152);
            return new{flags,filterInterface=(flags&2)!=0,notAuthenticated=(flags&8)!=0,notMediaConnected=(flags&16)!=0,paused=(flags&32)!=0,lowPower=(flags&64)!=0,endpointInterface=(flags&128)!=0,accessType=Marshal.ReadInt32(row,1144),directionType=Marshal.ReadInt32(row,1148),operStatus=Marshal.ReadInt32(row,1156),connectionType=Marshal.ReadInt32(row,1184)};
        }
        finally{Marshal.FreeHGlobal(row);}
    }
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetIfEntry2(IntPtr row);
    public static object InspectNativeSource(AssignedP2pSource source)
    {
        IntPtr row=Marshal.AllocHGlobal(168),address=Marshal.AllocHGlobal(80);
        try
        {
            InitializeIpInterfaceEntry(row);Marshal.WriteInt16(row,0,2);Marshal.WriteInt32(row,16,source.InterfaceIndex);
            uint status=GetIpInterfaceEntry(row);if(status!=0)throw new Win32Exception((int)status);
            InitializeUnicastIpAddressEntry(address);Marshal.WriteInt16(address,0,2);Marshal.Copy(source.Address.GetAddressBytes(),0,IntPtr.Add(address,4),4);Marshal.WriteInt32(address,40,source.InterfaceIndex);
            uint addressStatus=GetUnicastIpAddressEntry(address);
            return new{connected=Marshal.ReadByte(row,156)!=0,disabledDefault=Marshal.ReadByte(row,166)!=0,advertising=Marshal.ReadByte(row,40)!=0,forwarding=Marshal.ReadByte(row,41)!=0,weakHostSend=Marshal.ReadByte(row,42)!=0,weakHostReceive=Marshal.ReadByte(row,43)!=0,metric=Marshal.ReadInt32(row,148),zones=Enumerable.Range(0,16).Select(i=>Marshal.ReadInt32(row,80+i*4)).ToArray(),addressStatus,scopeId=addressStatus==0?(int?)Marshal.ReadInt32(address,68):null,skipAsSource=addressStatus==0?(bool?)(Marshal.ReadByte(address,61)!=0):null};
        }
        finally{Marshal.FreeHGlobal(row);Marshal.FreeHGlobal(address);}
    }
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern void InitializeUnicastIpAddressEntry(IntPtr row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetUnicastIpAddressEntry(IntPtr row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern void InitializeIpInterfaceEntry(IntPtr row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetIpInterfaceEntry(IntPtr row);
    public static object InspectSourcePolicy(AssignedP2pSource source)
    {
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);
        string script=$"$ip=Get-NetIPAddress -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -IPAddress '{source.Address}'; $if=Get-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore; [pscustomobject]@{{ SkipAsSource=[bool]$ip.SkipAsSource; DadState=$ip.AddressState.ToString(); IgnoreDefaultRoutes=$if.IgnoreDefaultRoutes.ToString(); Metric=[uint32]$if.InterfaceMetric; Automatic=$if.AutomaticMetric.ToString(); Compartment=$if.CompartmentId; Routes=@(Get-NetRoute -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {{ $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') }} | ForEach-Object {{ [pscustomobject]@{{ Prefix=$_.DestinationPrefix; Metric=$_.RouteMetric; InterfaceMetric=$_.InterfaceMetric; State=[string]$_.State; Protocol=[string]$_.Protocol }} }}) }} | ConvertTo-Json -Compress -Depth 5";
        using var json=JsonDocument.Parse(WindowsNetworkCommand.Run(script));
        string adapterScript=$"Get-NetAdapter -IncludeHidden -InterfaceIndex {source.InterfaceIndex} | Select-Object ifIndex,EndPointInterface,InterfaceOperationalStatus,MediaConnectionState,InterfaceType,AccessType,DirectionType,InterfaceAdminStatus | ConvertTo-Json -Compress";
        using var adapter=JsonDocument.Parse(WindowsNetworkCommand.Run(adapterScript));
        var nic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>Guid.TryParse(x.Id,out var id)&&id==source.InterfaceId);
        var address=nic.GetIPProperties().UnicastAddresses.Single(x=>x.Address.Equals(source.Address));
        return new{nativeAdapter=InspectNativeAdapter(source),nativeSource=InspectNativeSource(source),nativeDefaultRoutesDisabled=NativeDefaultRoutesDisabled(source.InterfaceIndex),cim=json.RootElement.Clone(),adapter=adapter.RootElement.Clone(),unicast=new{address.IsTransient,address.IsDnsEligible,PrefixOrigin=address.PrefixOrigin.ToString(),SuffixOrigin=address.SuffixOrigin.ToString(),address.AddressValidLifetime,address.AddressPreferredLifetime}};
    }
    private static string DnsArray(IEnumerable<string> addresses)=>"@("+string.Join(",",addresses.Select(x=>"'"+IPAddress.Parse(x).ToString()+"'"))+")";
    public static OwnedP2pInternetLease Create(AssignedP2pSource source,IPAddress peer,IReadOnlyList<IPAddress> phoneDns)
    {
        if(phoneDns.Count is <1 or >4)throw new ArgumentException("Expected the phone's bounded IPv4 DNS list.");foreach(var ip in phoneDns)TcpDirectProtocol.ValidateAddress(ip);
        var lease=new OwnedP2pInternetLease(source);
        try
        {
            lease.routes=OwnedP2pRouteLease.CreateInternetDefault(source,peer);lease.ValidateIdentity();lease.settingsMayHaveChanged=true;
            WindowsNetworkCommand.Run($"Set-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore -AutomaticMetric Disabled -InterfaceMetric 1; Set-DnsClientServerAddress -InterfaceIndex {source.InterfaceIndex} -ServerAddresses {DnsArray(phoneDns.Select(x=>x.ToString()))}");
            lease.appliedSourcePolicy=InspectSourcePolicy(source);
            if(!lease.ReadStaticDns().SequenceEqual(phoneDns.Select(x=>x.ToString())))throw new IOException("Owned DNS setting readback did not match the phone.");
            return lease;
        }
        catch{lease.Dispose();throw;}
    }
    public void TestExclusiveDefault(IPAddress destination){if(competing is not null)throw new InvalidOperationException("Only one competing default switch is permitted.");competing=OwnedP2pRouteLease.WithdrawCompetingDefault(source,destination);}
    public object Metadata()=>new{ownedIpv4DefaultConfigured=routes is not null&&disposed==0,ownedInterfaceDnsConfigured=settingsMayHaveChanged&&disposed==0,cleanupErrors=errors.ToArray(),competingDefault=competing?.Metadata(),appliedSourcePolicy,dnsRestoreVerified=dnsRestored,metricRestoreVerified=metricRestored,routes=routes?.Metadata(),addressesChanged=false,dhcpChanged=false,ipv6NotConfigured=true};
    public void Dispose()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        competing?.Dispose();
        if(!settingsMayHaveChanged){dnsRestored=true;metricRestored=true;}
        if(settingsMayHaveChanged)
        {
            try
            {
                ValidateIdentity(restoring: true);
                string dns=automaticDns?$"Set-DnsClientServerAddress -InterfaceIndex {source.InterfaceIndex} -ResetServerAddresses":$"Set-DnsClientServerAddress -InterfaceIndex {source.InterfaceIndex} -ServerAddresses {DnsArray(originalDns)}";
                string metric=automaticMetric?$"Set-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore -AutomaticMetric Enabled":$"Set-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore -AutomaticMetric Disabled -InterfaceMetric {originalMetric}";
                WindowsNetworkCommand.Run(dns+"; "+metric);
                var addresses=ReadStaticDns();
                dnsRestored=automaticDns?addresses.Length==0:addresses.SequenceEqual(originalDns);
                using var status=JsonDocument.Parse(WindowsNetworkCommand.Run($"Get-NetIPInterface -InterfaceIndex {source.InterfaceIndex} -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {{ [pscustomobject]@{{ Metric=[uint32]$_.InterfaceMetric; Automatic=$_.AutomaticMetric.ToString() }} }} | ConvertTo-Json -Compress"));
                metricRestored=automaticMetric?status.RootElement.GetProperty("Automatic").GetString()=="Enabled":status.RootElement.GetProperty("Automatic").GetString()=="Disabled"&&status.RootElement.GetProperty("Metric").GetUInt32()==originalMetric;
                if(!dnsRestored||!metricRestored)errors.Add("SettingsReadbackMismatch");
            }
            catch(Exception e){errors.Add(e.GetType().Name);}
        }
        routes?.Dispose();
    }
}
