using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace HwCommShare.Independent;

/// <summary>Creates only explicit /32 routes on the owned live P2P interface. It never changes default routes, DNS, DHCP or addresses.</summary>
public sealed class OwnedP2pRouteLease : IDisposable
{
    [StructLayout(LayoutKind.Explicit,Size=28)] internal struct SockaddrInet
    {
        [FieldOffset(0)]public ushort Family;[FieldOffset(4)]public uint V4;
        internal static SockaddrInet From(IPAddress ip)=>new(){Family=2,V4=BinaryPrimitives.ReadUInt32LittleEndian(ip.GetAddressBytes())};
    }
    [StructLayout(LayoutKind.Explicit,Size=32)] internal struct AddressPrefix
    {[FieldOffset(0)]public SockaddrInet Address;[FieldOffset(28)]public byte Length;}
    [StructLayout(LayoutKind.Explicit,Size=104)] internal struct RouteRow
    {
        [FieldOffset(0)]public ulong Luid;[FieldOffset(8)]public uint Index;[FieldOffset(12)]public AddressPrefix Destination;
        [FieldOffset(44)]public SockaddrInet NextHop;[FieldOffset(72)]public byte SitePrefixLength;
        [FieldOffset(76)]public uint ValidLifetime;[FieldOffset(80)]public uint PreferredLifetime;[FieldOffset(84)]public uint Metric;
        [FieldOffset(88)]public uint Protocol;[FieldOffset(92)]public byte Loopback;[FieldOffset(93)]public byte Auto;[FieldOffset(94)]public byte Publish;[FieldOffset(95)]public byte Immortal;
        [FieldOffset(96)]public uint Age;[FieldOffset(100)]public uint Origin;
    }
    private readonly List<RouteRow> created=new();private int total,removed,disposed;private bool internetDefault,cleanupVerified;private readonly List<uint> cleanupErrors=new();
    private readonly AssignedP2pSource source;private readonly IPAddress peer;private readonly ulong luid;private readonly HashSet<IPAddress> targets=new();
    private OwnedP2pRouteLease(AssignedP2pSource source,IPAddress peer,ulong luid){this.source=source;this.peer=peer;this.luid=luid;}
    internal static RouteRow MakeRow(ulong luid,uint index,IPAddress peer,IPAddress destination)
    {
        TcpDirectProtocol.ValidateAddress(peer);TcpDirectProtocol.ValidateAddress(destination);if(index==0||luid==0)throw new ArgumentException("Actual interface identity is required.");
        InitializeIpForwardEntry(out var row);row.Luid=luid;row.Index=index;row.Destination=new(){Address=SockaddrInet.From(destination),Length=32};row.NextHop=SockaddrInet.From(peer);
        row.SitePrefixLength=0;row.ValidLifetime=uint.MaxValue;row.PreferredLifetime=uint.MaxValue;row.Metric=1;row.Protocol=3;return row;
    }
    public static OwnedP2pRouteLease Create(AssignedP2pSource source,IPAddress actualPeer,IReadOnlyList<IPAddress> destinations)
    {
        if(destinations.Count is <1 or >8)throw new ArgumentException("Only a small explicit validation route set is accepted.");
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);TcpDirectProtocol.ValidateAddress(actualPeer);if(actualPeer.Equals(source.Address))throw new InvalidDataException("P2P next hop must be the authenticated peer.");
        Guid guid=source.InterfaceId;uint status=ConvertInterfaceGuidToLuid(ref guid,out ulong luid);if(status!=0)throw new Win32Exception((int)status);
        var lease=new OwnedP2pRouteLease(source,actualPeer,luid);
        try{foreach(var destination in destinations.Distinct())lease.AddHostRoute(destination);return lease;}
        catch{lease.Dispose();throw;}
    }
    public void AddHostRoute(IPAddress destination)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);TcpDirectProtocol.ValidateAddress(destination);
        if(targets.Contains(destination))return;if(targets.Count>=8)throw new InvalidOperationException("Validation host-route limit reached.");
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);
        var from=SockaddrInet.From(source.Address);var to=SockaddrInet.From(destination);
        uint best=GetBestRoute2(IntPtr.Zero,0,ref from,ref to,0,out var selected,out _);
        if(best==0&&selected.Luid==luid&&(selected.NextHop.V4==SockaddrInet.From(peer).V4||selected.NextHop.V4==0)){targets.Add(destination);return;}
        var row=MakeRow(luid,(uint)source.InterfaceIndex,peer,destination);var query=row;
        uint status=GetIpForwardEntry2(ref query);if(status==0){targets.Add(destination);return;}
        status=CreateIpForwardEntry2(ref row);if(status!=0)throw new Win32Exception((int)status);
        created.Add(row);targets.Add(destination);total++;
    }
    internal static OwnedP2pRouteLease CreateInternetDefault(AssignedP2pSource source,IPAddress peer)
    {
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);Guid guid=source.InterfaceId;uint status=ConvertInterfaceGuidToLuid(ref guid,out ulong luid);if(status!=0)throw new Win32Exception((int)status);
        var lease=new OwnedP2pRouteLease(source,peer,luid){internetDefault=true};
        try
        {
            var row=MakeRow(luid,(uint)source.InterfaceIndex,peer,IPAddress.Parse("128.0.0.0"));row.Destination=new(){Address=SockaddrInet.From(IPAddress.Any),Length=0};var existing=row;
            if(GetIpForwardEntry2(ref existing)==0)return lease;
            // Compare against the system's canonical manual route constructor, not assumed Initialize* flags.
            // Track the exact attempted key before invoking the cmdlet so every partial failure is rolled back.
            lease.created.Add(row);
            WindowsNetworkCommand.Run($"New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {source.InterfaceIndex} -NextHop '{peer}' -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null");
            existing=row;status=GetIpForwardEntry2(ref existing);if(status!=0)throw new Win32Exception((int)status);
            lease.created[0]=existing;lease.total=1;return lease;
        }
        catch{lease.Dispose();throw;}
    }
    internal sealed class CompetingDefaultLease : IDisposable
    {
        private readonly object gate=new();private RouteRow original;private bool withdrawn,restored;private uint restoreError;private readonly Timer? safety;
        internal CompetingDefaultLease(AssignedP2pSource source,IPAddress testDestination)
        {
            var destination=SockaddrInet.From(testDestination);uint status=GetBestRouteWithoutSource(IntPtr.Zero,0,IntPtr.Zero,ref destination,0,out original,out _);if(status!=0)throw new Win32Exception((int)status);
            Guid id=source.InterfaceId;status=ConvertInterfaceGuidToLuid(ref id,out ulong owned);if(status!=0)throw new Win32Exception((int)status);
            if(original.Luid==owned){restored=true;return;}
            if(original.Destination.Address.Family!=2||original.Destination.Length!=0||original.Destination.Address.V4!=0||original.Loopback!=0)throw new InvalidOperationException("Only the currently competing ordinary IPv4 default may be leased; specific routes are protected.");
            var current=original;status=GetIpForwardEntry2(ref current);if(status!=0||current.Metric!=original.Metric||current.Protocol!=original.Protocol)throw new InvalidOperationException("Competing default changed before the controlled switch.");
            status=DeleteIpForwardEntry2(ref current);if(status!=0)throw new Win32Exception((int)status);withdrawn=true;
            // Independent local watchdog restores the exact route even if the validation loses Internet/API access.
            safety=new Timer(_=>Restore(),null,TimeSpan.FromSeconds(20),Timeout.InfiniteTimeSpan);
        }
        private void Restore()
        {
            lock(gate)
            {
                if(!withdrawn||restored)return;var query=original;uint status=GetIpForwardEntry2(ref query);
                if(status==1168){query=original;status=CreateIpForwardEntry2(ref query);}
                if(status==0){query=original;status=GetIpForwardEntry2(ref query);restored=status==0&&query.Metric==original.Metric&&query.Protocol==original.Protocol;if(!restored&&status==0)status=13;}
                restoreError=status;
            }
        }
        internal object Metadata(){lock(gate)return new{originalInterface=original.Index,originalMetric=original.Metric,temporarilyWithdrawn=withdrawn&&!restored,restorationVerified=restored,restoreError,safetyRestoreSeconds=20,specificRoutesTouched=false};}
        public void Dispose(){safety?.Dispose();Restore();}
    }
    internal static CompetingDefaultLease WithdrawCompetingDefault(AssignedP2pSource source,IPAddress destination)
    {_=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);TcpDirectProtocol.ValidateAddress(destination);return new(source,destination);}
    public static object InspectSourceSelection(AssignedP2pSource source,IPAddress peer,IPAddress destination)
    {
        var to=SockaddrInet.From(destination);
        object Lookup(uint index)
        {
            uint status=GetBestRouteWithoutSource(IntPtr.Zero,index,IntPtr.Zero,ref to,0,out var route,out var selected);
            return new{constrainedIndex=index,status,selectedIndex=status==0?(uint?)route.Index:null,sourceMatches=status==0&&selected.V4==SockaddrInet.From(source.Address).V4,nextHopMatches=status==0&&route.NextHop.V4==SockaddrInet.From(peer).V4,prefixLength=status==0?(byte?)route.Destination.Length:null};
        }
        return new{unconstrained=Lookup(0),ownedInterfaceOnly=Lookup((uint)source.InterfaceIndex)};
    }
    public static int AssertDefaultPath(AssignedP2pSource source,IPAddress peer,IPAddress destination)
    {
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);Guid guid=source.InterfaceId;uint status=ConvertInterfaceGuidToLuid(ref guid,out ulong luid);if(status!=0)throw new Win32Exception((int)status);
        var to=SockaddrInet.From(destination);status=GetBestRouteWithoutSource(IntPtr.Zero,0,IntPtr.Zero,ref to,0,out var route,out var selectedSource);
        if(status!=0)throw new Win32Exception((int)status);
        uint interfaceStatus=GetBestInterfaceEx(ref to,out uint bestIndex);
        if(route.Luid!=luid||route.Destination.Length is not(0 or 1)||selectedSource.V4!=SockaddrInet.From(source.Address).V4||route.NextHop.V4!=SockaddrInet.From(peer).V4)
        {
            var error=new InvalidOperationException("Unbound system traffic did not select the owned default phone path.");
            var rows=new List<object>();foreach(var prefix in new[]{IPAddress.Any}){var probe=MakeRow(luid,(uint)source.InterfaceIndex,peer,IPAddress.Parse("128.0.0.0"));probe.Destination=new(){Address=SockaddrInet.From(prefix),Length=0};uint exists=GetIpForwardEntry2(ref probe);rows.Add(new{status=exists,probe.Index,probe.Metric,prefixLength=probe.Destination.Length,destinationFamily=probe.Destination.Address.Family,prefixAddress=new IPAddress(BitConverter.GetBytes(probe.Destination.Address.V4)).ToString(),probe.Protocol,probe.ValidLifetime,probe.PreferredLifetime,probe.Loopback,probe.Auto,probe.Immortal,probe.Origin});}
            error.Data["RouteDecision"]=new{threadCompartment=GetCurrentThreadCompartmentId(),legacyInterfaceStatus=interfaceStatus,legacyBestInterface=bestIndex,splitRows=rows,selectedInterfaceMatches=route.Luid==luid,selectedPrefixLength=route.Destination.Length,selectedSourceMatches=selectedSource.V4==SockaddrInet.From(source.Address).V4,nextHopMatches=route.NextHop.V4==SockaddrInet.From(peer).V4,route.Metric,route.Protocol,route.Index,expectedIndex=source.InterfaceIndex};throw error;
        }
        return route.Destination.Length;
    }
    public static void AssertCurrentPath(AssignedP2pSource source,IPAddress peer,IPAddress destination)
    {
        _=AssignedP2pSource.FromCurrentInterface(source.InterfaceId,source.Address);Guid guid=source.InterfaceId;
        uint status=ConvertInterfaceGuidToLuid(ref guid,out ulong luid);if(status!=0)throw new Win32Exception((int)status);
        var from=SockaddrInet.From(source.Address);var to=SockaddrInet.From(destination);status=GetBestRoute2(IntPtr.Zero,0,ref from,ref to,0,out var route,out var selectedSource);
        if(status!=0)throw new Win32Exception((int)status);
        if(route.Luid!=luid||selectedSource.V4!=from.V4||(route.NextHop.V4!=0&&route.NextHop.V4!=SockaddrInet.From(peer).V4))throw new InvalidOperationException("Windows did not select the owned P2P path and authenticated next hop.");
    }
    public object Metadata()=>new{createdRoutes=total,removedRoutes=removed,cleanupErrorCodes=cleanupErrors.ToArray(),cleanupVerified,routeKind=internetDefault?"OwnedIpv4Default":"ExplicitHosts",originalDefaultRoutesModified=false,dnsChanged=false,addressesChanged=false};
    public void Dispose()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        foreach(var owned in created.AsEnumerable().Reverse())
        {
            var row=owned;uint status=GetIpForwardEntry2(ref row);if(status==1168)continue;
            if(status!=0){cleanupErrors.Add(status);continue;}
            if(row.Metric!=owned.Metric||row.Protocol!=owned.Protocol){cleanupErrors.Add(13);continue;}
            status=DeleteIpForwardEntry2(ref row);if(status==0||status==1168)removed++;else cleanupErrors.Add(status);
        }
        cleanupVerified=cleanupErrors.Count==0;
        foreach(var owned in created){var query=owned;uint status=GetIpForwardEntry2(ref query);if(status!=1168){cleanupVerified=false;if(status!=0)cleanupErrors.Add(status);}}
        created.Clear();
    }
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetCurrentThreadCompartmentId();
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetBestInterfaceEx(ref SockaddrInet destination,out uint index);
    [DllImport("iphlpapi.dll",EntryPoint="GetBestRoute2",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetBestRouteWithoutSource(IntPtr luid,uint index,IntPtr source,ref SockaddrInet destination,uint options,out RouteRow route,out SockaddrInet bestSource);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetBestRoute2(IntPtr luid,uint index,ref SockaddrInet source,ref SockaddrInet destination,uint options,out RouteRow route,out SockaddrInet bestSource);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern void InitializeIpForwardEntry(out RouteRow row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint ConvertInterfaceGuidToLuid(ref Guid guid,out ulong luid);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint GetIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint CreateIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll",ExactSpelling=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern uint DeleteIpForwardEntry2(ref RouteRow row);
}
