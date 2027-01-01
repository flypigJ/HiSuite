using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace HwCommShare.RawIp;

internal enum AlternativeInternet { None, Online, LimitedWifi, Unknown }
internal enum RoutePreference { Auto, Wifi, Phone }

internal sealed class InternetSelection
{
    private AlternativeInternet? previous;
    private long since;
    private bool preferPhone;
    internal string Reason { get; private set; } = "checking";

    // null withdraws the phone default; a high metric leaves the choice to Windows.
    internal uint? DefaultMetric(AlternativeInternet alternative, long now,
        RoutePreference preference = RoutePreference.Auto, bool wifiConnected = true)
    {
        if (preference != RoutePreference.Auto) previous = null;
        if (preference == RoutePreference.Phone)
        {
            preferPhone = false;
            Reason = "manual-phone";
            return 0u;
        }
        if (preference == RoutePreference.Wifi && wifiConnected)
        {
            preferPhone = false;
            Reason = "manual-wifi";
            return null;
        }
        // Address changes (including our own) can arrive in bursts. Count
        // elapsed time, not callbacks. Only override a single WLAN uplink.
        if (previous != alternative) since = now;
        previous = alternative;
        switch (alternative)
        {
            case AlternativeInternet.None:
                preferPhone = false;
                Reason = "no-default";
                return 256;
            case AlternativeInternet.LimitedWifi:
                preferPhone |= now - since >= 4000;
                Reason = preferPhone ? "wifi-limited" : "checking-wifi";
                return preferPhone ? 0u : 256u;
            case AlternativeInternet.Online:
                if (preferPhone && now - since < 2000)
                {
                    Reason = "wifi-recovering";
                    return 0;
                }
                preferPhone = false;
                Reason = "wifi-online";
                return null;
            default:
                preferPhone = false;
                Reason = "system";
                return 256;
        }
    }

    internal sealed record Snapshot(AlternativeInternet Alternative, HashSet<uint> Wifi, HashSet<uint> ProxyTuns);

    private static readonly string[] LocalProxyTunNames =
        ["Meta", "Mihomo", "Clash", "sing-tun", "sing-box", "xray", "v2ray", "nekobox", "hiddify"];

    internal static bool IsLocalProxyTun(NetworkInterfaceType type, string? name, string? description, IEnumerable<IPAddress> ipv4Addresses)
    {
        // Local transparent proxy TUN shims (Clash/Mihomo/sing-box) use IANA PropVirtual (53)
        // with RFC 2544 Fake-IP (198.18.0.0/15) or well-known proxy TUN names.
        if ((int)type != 53) return false;
        foreach (var addr in ipv4Addresses)
        {
            byte[] bytes = addr.GetAddressBytes();
            if (bytes.Length == 4 && bytes[0] == 198 && (bytes[1] & 0xFE) == 18) return true;
        }
        static bool MatchesProxyName(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            foreach (string token in LocalProxyTunNames)
            {
                if (value.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                    value.StartsWith(token + " ", StringComparison.OrdinalIgnoreCase) ||
                    value.StartsWith(token + "-", StringComparison.OrdinalIgnoreCase) ||
                    value.StartsWith(token + "_", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
        return MatchesProxyName(name) || MatchesProxyName(description);
    }

    internal static Snapshot Inspect(Guid directId, uint tunnel, Func<Guid, bool>? restricted = null,
        RoutePreference preference = RoutePreference.Auto)
    {
        var defaults = TunnelRoutes.DefaultInterfaces();
        var wifi = new HashSet<uint>();
        var proxyTuns = new HashSet<uint>();
        var candidates = new Dictionary<Guid, bool>();
        foreach (var nic in Ipv4Adapter.Active())
        {
            uint index = nic.Index;
            if (nic.Id == directId || index == tunnel) continue;
            if (IsLocalProxyTun(nic.Type, nic.Name, nic.Description, nic.Addresses))
            {
                proxyTuns.Add(index);
                continue;
            }
            bool wlan = nic.Type == NetworkInterfaceType.Wireless80211;
            if (wlan) wifi.Add(index);
            if (defaults.Contains(index)) candidates[nic.Id] = wlan;
        }
        return new(Evaluate(candidates, restricted, preference, wifi.Count != 0), wifi, proxyTuns);
    }

    internal static AlternativeInternet Evaluate(Dictionary<Guid, bool> candidates, Func<Guid, bool>? restricted,
        RoutePreference preference, bool wifiConnected)
    {
        if (candidates.Count == 0) return AlternativeInternet.None;
        // Windows profile queries can block while adapters are coming up. Only
        // automatic selection (including lost Wi-Fi) uses their result.
        if (preference == RoutePreference.Phone || (preference == RoutePreference.Wifi && wifiConnected))
            return AlternativeInternet.Unknown;
        // A captive portal can coexist with a stale NLM Internet flag. Never
        // use an unrelated profile to promote the phone over a wired/VPN exit.
        if (RestrictedWifi(candidates, restricted)) return AlternativeInternet.LimitedWifi;
        try { return Classify(candidates, Connectivity()); }
        catch (COMException) { return AlternativeInternet.Unknown; }
    }

    internal static bool RestrictedWifi(Dictionary<Guid, bool> candidates, Func<Guid, bool>? restricted) =>
        restricted != null && candidates.Count == 1 && candidates.First() is { Value: true } wlan && restricted(wlan.Key);

    internal static AlternativeInternet Classify(Dictionary<Guid, bool> candidates, Dictionary<Guid, int> flags)
    {
        if (candidates.Count == 0) return AlternativeInternet.None;
        if (candidates.Any(item => item.Value && (flags.GetValueOrDefault(item.Key) & 0x40) != 0))
            return AlternativeInternet.Online;
        // Only prefer the phone over a connected WLAN after NLM actually reports IPv4 local/subnet access.
        bool limited = candidates.Count == 1 && candidates.All(item => item.Value && (flags.GetValueOrDefault(item.Key) & 0x31) != 0);
        return limited ? AlternativeInternet.LimitedWifi : AlternativeInternet.Unknown;
    }

    // Read-only kernel route lookups. Two ordinary public destinations also detect common split VPN routing.
    private static readonly IPAddress[] Targets = [IPAddress.Parse("13.107.4.52"), IPAddress.Parse("202.38.64.1")];
    internal static string Exit(uint tunnel, HashSet<uint> wifi, IReadOnlySet<uint>? proxyTuns = null, uint directIndex = 0)
    {
        string Classify(uint index) => index == 0 ? "unknown" :
            index == tunnel || (directIndex != 0 && index == directIndex) ? "phone" :
            wifi.Contains(index) ? "wifi" : "other";
        string first = Classify(TunnelRoutes.Selected(Targets[0], proxyTuns));
        return first == Classify(TunnelRoutes.Selected(Targets[1], proxyTuns)) ? first : "mixed";
    }

    // INetworkConnection is dual. GetAdapterId returns a GUID via its native vtable.
    [ComImport, Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IConnection
    {
        void GetNetwork(out IntPtr network);
        void IsConnectedToInternet(out short connected);
        void IsConnected(out short connected);
        void GetConnectivity(out int connectivity);
        void GetConnectionId(out Guid id);
        void GetAdapterId(out Guid id);
    }

    [ComImport, Guid("DCB00006-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IEnumConnections
    {
        void GetNewEnum(out IntPtr enumVar);
        [PreserveSig] int Next(uint celt, [MarshalAs(UnmanagedType.Interface)] out IConnection? rgelt, out uint pceltFetched);
        void Skip(uint celt);
        void Reset();
        void Clone(out IntPtr copy);
    }

    [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetworkListManager
    {
        void GetNetworks(int flags, out IntPtr networks);
        void GetNetwork(Guid id, out IntPtr network);
        void GetNetworkConnections([MarshalAs(UnmanagedType.Interface)] out IEnumConnections connections);
    }

    private static Dictionary<Guid, int> Connectivity()
    {
        var result = new Dictionary<Guid, int>();
        var manager = (INetworkListManager)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"), true)!)!;
        try
        {
            manager.GetNetworkConnections(out var connections);
            try
            {
                while (connections.Next(1, out var connection, out uint fetched) == 0 && fetched == 1 && connection is not null)
                {
                    try
                    {
                        connection.GetAdapterId(out var id);
                        connection.GetConnectivity(out int flags);
                        result[id] = result.GetValueOrDefault(id) | flags;
                    }
                    finally { Marshal.ReleaseComObject(connection); }
                }
            }
            finally { Marshal.ReleaseComObject(connections); }
        }
        finally { Marshal.ReleaseComObject(manager); }
        return result;
    }
}
