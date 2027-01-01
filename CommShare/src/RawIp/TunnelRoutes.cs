using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace HwCommShare.RawIp;

internal static class TunnelRoutes
{
    // Windows SDK MIB_IPFORWARD_ROW2, AF_INET fields used by the x64 product.
    [StructLayout(LayoutKind.Explicit, Size = 104)]
    internal struct Row
    {
        [FieldOffset(0)] internal ulong Luid;
        [FieldOffset(8)] internal uint Index;
        [FieldOffset(12)] internal ushort Family;
        [FieldOffset(16)] internal uint Address;
        [FieldOffset(40)] internal byte Prefix;
        [FieldOffset(44)] internal ushort NextHopFamily;
        [FieldOffset(48)] internal uint NextHopAddress;
        [FieldOffset(72)] internal byte SitePrefix;
        [FieldOffset(84)] internal uint Metric;
        [FieldOffset(88)] internal uint Protocol;
        [FieldOffset(92)] internal byte Loopback;
        [FieldOffset(93)] internal byte Autoconfigure;
        [FieldOffset(94)] internal byte Publish;
        [FieldOffset(95)] internal byte Immortal;
    }

    private static IEnumerable<Row> Rows()
    {
        Check(GetIpForwardTable2(2, out var table));
        try
        {
            int count = Marshal.ReadInt32(table);
            var rowPtr = table + 8; // Align the first row after NumEntries.
            for (int i = 0; i < count; i++, rowPtr += Marshal.SizeOf<Row>())
            {
                var row = Marshal.PtrToStructure<Row>(rowPtr);
                yield return row;
            }
        }
        finally { FreeMibTable(table); }
    }

    internal static IEnumerable<string> ReadPrefixes() =>
        Rows().Select(row => new IPAddress(BitConverter.GetBytes(row.Address)) + "/" + row.Prefix);

    internal static HashSet<uint> DefaultInterfaces() =>
        Rows().Where(row => row.Prefix == 0).Select(row => row.Index).ToHashSet();

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private struct SocketAddress
    {
        [FieldOffset(0)] internal ushort Family;
        [FieldOffset(4)] internal uint Address;
    }

    internal static uint Selected(IPAddress destination, IReadOnlySet<uint>? ignoredInterfaces = null)
    {
        var target = new SocketAddress { Family = 2, Address = BitConverter.ToUInt32(destination.GetAddressBytes()) };
        uint primary = GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, ref target, 0, out var row, out _) == 0 ? row.Index : 0;
        if (primary == 0 || ignoredInterfaces is null || ignoredInterfaces.Count == 0 || !ignoredInterfaces.Contains(primary))
            return primary;
        uint destBits = BinaryPrimitives.ReadUInt32BigEndian(destination.GetAddressBytes());
        var metricCache = new Dictionary<ulong, uint>();
        var upCache = new Dictionary<ulong, bool>();
        var candidates = new List<(uint Index, uint AddressBits, byte Prefix, ulong EffectiveMetric)>();
        foreach (var entry in Rows())
        {
            if (entry.Loopback != 0 || entry.Prefix > 32 || ignoredInterfaces.Contains(entry.Index)) continue;
            if (!upCache.TryGetValue(entry.Luid, out bool up))
                upCache[entry.Luid] = up = FastInterfaceCheck.IsOperUpLuid(entry.Luid);
            if (!up) continue;
            if (!metricCache.TryGetValue(entry.Luid, out uint ifMetric))
                metricCache[entry.Luid] = ifMetric = FastInterfaceCheck.GetIpv4InterfaceMetric(entry.Luid);
            uint routeBits = BinaryPrimitives.ReadUInt32BigEndian(BitConverter.GetBytes(entry.Address));
            candidates.Add((entry.Index, routeBits, entry.Prefix, (ulong)entry.Metric + ifMetric));
        }
        return SelectBestPrefixAndMetric(destBits, candidates, ignoredInterfaces);
    }

    internal static uint SelectBestPrefixAndMetric(
        uint destBits,
        IEnumerable<(uint Index, uint AddressBits, byte Prefix, ulong EffectiveMetric)> routes,
        IReadOnlySet<uint> ignoredInterfaces)
    {
        uint bestIndex = 0;
        int bestPrefix = -1;
        ulong bestMetric = ulong.MaxValue;
        foreach (var route in routes)
        {
            if (route.Prefix > 32 || ignoredInterfaces.Contains(route.Index)) continue;
            uint mask = route.Prefix == 0 ? 0u : ~0u << (32 - route.Prefix);
            if ((destBits & mask) != (route.AddressBits & mask)) continue;
            if (route.Prefix > bestPrefix || (route.Prefix == bestPrefix && route.EffectiveMetric < bestMetric))
            {
                bestPrefix = route.Prefix;
                bestMetric = route.EffectiveMetric;
                bestIndex = route.Index;
            }
        }
        return bestIndex;
    }

    private static Row OnLink(uint index, IPAddress address, byte prefix, uint metric)
    {
        InitializeIpForwardEntry(out var row);
        row.Index = index;
        row.Family = row.NextHopFamily = 2;
        row.Address = BitConverter.ToUInt32(address.GetAddressBytes());
        row.Prefix = prefix;
        row.SitePrefix = 0;
        row.Metric = metric;
        row.Protocol = 3; // MIB_IPPROTO_NETMGMT.
        row.Loopback = row.Autoconfigure = row.Publish = row.Immortal = 0;
        return row;
    }

    internal static void Add(uint index, IPAddress address, byte prefix, uint metric)
    {
        var row = OnLink(index, address, prefix, metric);
        Check(CreateIpForwardEntry2(ref row));
    }

    internal static void ChangeMetric(uint index, uint metric)
    {
        var row = OnLink(index, IPAddress.Any, 0, metric);
        Check(GetIpForwardEntry2(ref row));
        row.Metric = metric;
        Check(SetIpForwardEntry2(ref row));
    }

    internal static void Remove(uint index, IPAddress address, byte prefix)
    {
        var row = OnLink(index, address, prefix, 0);
        uint error = DeleteIpForwardEntry2(ref row);
        if (error != 1168) Check(error);
    }

    private static Row ViaGateway(uint index, IPAddress address, byte prefix, IPAddress nextHop, uint metric)
    {
        var row = OnLink(index, address, prefix, metric);
        row.NextHopAddress = BitConverter.ToUInt32(nextHop.GetAddressBytes());
        return row;
    }

    internal static void AddGateway(uint index, IPAddress address, byte prefix, IPAddress nextHop, uint metric)
    {
        var row = ViaGateway(index, address, prefix, nextHop, metric);
        uint error = CreateIpForwardEntry2(ref row);
        if (error == 5010) ChangeGatewayMetric(index, address, prefix, nextHop, metric);
        else Check(error);
    }

    internal static void ChangeGatewayMetric(uint index, IPAddress address, byte prefix, IPAddress nextHop, uint metric)
    {
        var row = ViaGateway(index, address, prefix, nextHop, metric);
        Check(GetIpForwardEntry2(ref row));
        row.Metric = metric;
        Check(SetIpForwardEntry2(ref row));
    }

    internal static void RemoveGateway(uint index, IPAddress address, byte prefix, IPAddress nextHop)
    {
        var row = ViaGateway(index, address, prefix, nextHop, 0);
        uint error = DeleteIpForwardEntry2(ref row);
        if (error != 1168) Check(error);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DnsSettings
    {
        internal uint Version;
        internal ulong Flags;
        internal IntPtr Domain;
        internal string NameServer;
        internal IntPtr SearchList;
        internal uint RegistrationEnabled, RegisterAdapterName, EnableLlmnr, QueryAdapterName;
        internal IntPtr ProfileNameServer;
    }

    internal static void SetDns(Guid adapter, IEnumerable<IPAddress> servers)
    {
        var settings = new DnsSettings { Version = 1, Flags = 2, NameServer = string.Join(",", servers) };
        Check(SetInterfaceDnsSettings(adapter, ref settings));
    }

    private static void Check(uint error)
    {
        if (error != 0) throw new Win32Exception((int)error);
    }

    [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
    [DllImport("iphlpapi.dll")] private static extern void FreeMibTable(IntPtr table);
    [DllImport("iphlpapi.dll")] private static extern void InitializeIpForwardEntry(out Row row);
    [DllImport("iphlpapi.dll")] private static extern uint CreateIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] private static extern uint SetIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] private static extern uint DeleteIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] private static extern uint GetBestRoute2(IntPtr luid, uint index, IntPtr source, ref SocketAddress destination, uint options, out Row row, out SocketAddress bestSource);
    [DllImport("iphlpapi.dll")] private static extern uint SetInterfaceDnsSettings(Guid adapter, ref DnsSettings settings);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);
    [DllImport("iphlpapi.dll")] private static extern uint GetIpInterfaceEntry(ref MibIpInterfaceRow row);
    [DllImport("iphlpapi.dll")] private static extern uint SetIpInterfaceEntry(ref MibIpInterfaceRow row);

    /// <summary>
    /// Maintains a companion 0.0.0.0/0 -> peer route on the owned Wi-Fi Direct GO interface (IF_TYPE_IEEE80211 = 71)
    /// when a local proxy TUN (sing-tun/Clash Meta) is active alongside phone sharing.
    /// Unbound Windows apps ignore GO routes and continue using Wintun, while sing-tun skips Wintun (IfType 53),
    /// auto-detects this IEEE80211 route, and binds its outbound sockets via IP_UNICAST_IF to the phone link.
    /// </summary>
    internal sealed class P2pCompanionDefaultRoute : IDisposable
    {
        private readonly ulong luid;
        private readonly IPAddress nextHop;
        private readonly bool originalMetricCaptured;
        private readonly byte originalUseAutoMetric;
        private readonly uint originalInterfaceMetric;
        private readonly uint originalNlMtu;
        private readonly byte originalDisableDefaultRoutes;
        private uint? currentRouteMetric;
        private bool interfaceMetricOverridden;
        private bool disposed;

        internal uint InterfaceIndex { get; }

        internal P2pCompanionDefaultRoute(Guid interfaceId, IPAddress nextHop)
        {
            this.nextHop = nextHop;
            Guid guid = interfaceId;
            if (ConvertInterfaceGuidToLuid(ref guid, out luid) == 0 &&
                ConvertInterfaceLuidToIndex(ref luid, out uint idx) == 0)
            {
                InterfaceIndex = idx;
                var row = new MibIpInterfaceRow { Family = 2, InterfaceLuid = luid };
                if (GetIpInterfaceEntry(ref row) == 0)
                {
                    originalMetricCaptured = true;
                    originalUseAutoMetric = row.UseAutomaticMetric;
                    originalInterfaceMetric = row.Metric;
                    originalNlMtu = row.NlMtu;
                    originalDisableDefaultRoutes = row.DisableDefaultRoutes;
                }
            }
        }

        internal void Sync(uint? wintunDefaultMetric, bool hasProxyTun)
        {
            if (disposed || InterfaceIndex == 0) return;
            bool needLowIfMetric = hasProxyTun && wintunDefaultMetric.HasValue;
            uint? desired = hasProxyTun && wintunDefaultMetric.HasValue
                ? (wintunDefaultMetric.Value == 0u ? 7u : wintunDefaultMetric.Value + 5u)
                : null;
            try
            {
                if (needLowIfMetric != interfaceMetricOverridden && originalMetricCaptured)
                {
                    var row = new MibIpInterfaceRow { Family = 2, InterfaceLuid = luid };
                    if (GetIpInterfaceEntry(ref row) == 0)
                    {
                        row.SitePrefixLength = 0;
                        if (needLowIfMetric)
                        {
                            row.UseAutomaticMetric = 0;
                            row.Metric = 1;
                            row.NlMtu = PacketCodec.DefaultTunnelPayloadMtu;
                            row.DisableDefaultRoutes = 0;
                        }
                        else
                        {
                            row.UseAutomaticMetric = originalUseAutoMetric;
                            row.Metric = originalInterfaceMetric;
                            if (originalNlMtu >= 576)
                                row.NlMtu = originalNlMtu;
                            row.DisableDefaultRoutes = originalDisableDefaultRoutes;
                        }
                        if (SetIpInterfaceEntry(ref row) == 0)
                            interfaceMetricOverridden = needLowIfMetric;
                    }
                }
                if (currentRouteMetric == desired) return;
                if (desired is null)
                {
                    RemoveGateway(InterfaceIndex, IPAddress.Any, 0, nextHop);
                }
                else if (currentRouteMetric.HasValue)
                {
                    ChangeGatewayMetric(InterfaceIndex, IPAddress.Any, 0, nextHop, desired.Value);
                }
                else
                {
                    AddGateway(InterfaceIndex, IPAddress.Any, 0, nextHop, desired.Value);
                }
                currentRouteMetric = desired;
            }
            catch (Win32Exception)
            {
                // Best-effort companion route for proxy TUN coexistence; never breaks core Wintun sharing.
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            if (InterfaceIndex == 0) return;
            try
            {
                if (currentRouteMetric.HasValue)
                {
                    RemoveGateway(InterfaceIndex, IPAddress.Any, 0, nextHop);
                    currentRouteMetric = null;
                }
            }
            catch { }
            try
            {
                if (interfaceMetricOverridden && originalMetricCaptured)
                {
                    var row = new MibIpInterfaceRow { Family = 2, InterfaceLuid = luid };
                    if (GetIpInterfaceEntry(ref row) == 0)
                    {
                        row.SitePrefixLength = 0;
                        row.UseAutomaticMetric = originalUseAutoMetric;
                        row.Metric = originalInterfaceMetric;
                        if (originalNlMtu >= 576)
                            row.NlMtu = originalNlMtu;
                        row.DisableDefaultRoutes = originalDisableDefaultRoutes;
                        SetIpInterfaceEntry(ref row);
                    }
                    interfaceMetricOverridden = false;
                }
            }
            catch { }
        }
    }
}
