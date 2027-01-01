using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

// Windows SDK x64 IP Helper rows. These are also used to configure and
// verify the tunnel, so reads and writes must use the same layouts.
[StructLayout(LayoutKind.Explicit, Size = 168)]
internal struct MibIpInterfaceRow
{
    [FieldOffset(0)] internal ushort Family;
    [FieldOffset(8)] internal ulong InterfaceLuid;
    [FieldOffset(16)] internal uint InterfaceIndex;
    [FieldOffset(44)] internal byte UseAutomaticMetric;
    [FieldOffset(56)] internal uint DadTransmits;
    [FieldOffset(144)] internal uint SitePrefixLength;
    [FieldOffset(148)] internal uint Metric;
    [FieldOffset(152)] internal uint NlMtu;
    [FieldOffset(166)] internal byte DisableDefaultRoutes;
}

[StructLayout(LayoutKind.Explicit, Size = 80)]
internal struct MibUnicastIpAddressRow
{
    [FieldOffset(0)] internal ushort AddressFamily;
    [FieldOffset(4)] internal uint Ipv4Address;
    [FieldOffset(32)] internal ulong InterfaceLuid;
    [FieldOffset(40)] internal uint InterfaceIndex;
    [FieldOffset(44)] internal int PrefixOrigin;
    [FieldOffset(48)] internal int SuffixOrigin;
    [FieldOffset(60)] internal byte OnLinkPrefixLength;
    [FieldOffset(61)] internal byte SkipAsSource;
    [FieldOffset(64)] internal int DadState;
}

[StructLayout(LayoutKind.Explicit, Size = 1352)]
internal struct MibIfRow2
{
    [FieldOffset(0)] internal ulong InterfaceLuid;
    [FieldOffset(8)] internal uint InterfaceIndex;
    [FieldOffset(12)] internal Guid InterfaceGuid;
    [FieldOffset(28)] internal InterfaceText Alias;
    [FieldOffset(542)] internal InterfaceText Description;
    [FieldOffset(1056)] internal uint PhysicalAddressLength;
    [FieldOffset(1060)] internal InterfaceAddress PhysicalAddress;
    [FieldOffset(1128)] internal NetworkInterfaceType Type;
    [FieldOffset(1156)] internal int OperStatus;

    [InlineArray(257)]
    internal struct InterfaceText
    {
        private ushort first;
        public override readonly string ToString()
        {
            ReadOnlySpan<ushort> words = this;
            int end = words.IndexOf((ushort)0);
            return new string(MemoryMarshal.Cast<ushort, char>(end < 0 ? words : words[..end]));
        }
    }

    [InlineArray(32)]
    internal struct InterfaceAddress { private byte first; }
}

// Do not fetch DNS, gateway lists or driver statistics while Windows is
// bringing up a virtual adapter. Join the live IPv4 tables by LUID, never by
// display name or by a recycled interface index alone.
internal sealed record Ipv4Adapter(Guid Id, uint Index, NetworkInterfaceType Type, string Name,
    string Description, byte[] Mac, IPAddress[] Addresses)
{
    private const ushort Inet = 2;
    private const int WithoutStatistics = 2; // MibIfEntryNormalWithoutStatistics

    internal static Ipv4Adapter[] Active()
    {
        try { return Native(); }
        catch (Exception e) when (e is NetworkInformationException or EntryPointNotFoundException)
        {
            // Older stacks and adapters disappearing mid-snapshot must not
            // leave an incomplete set of candidates for routing or ownership.
            return Managed();
        }
    }

    internal static Ipv4Adapter[] Native()
    {
        var interfaces = Rows<MibIpInterfaceRow>(GetIpInterfaceTable(Inet, out var ports), ports);
        var addresses = Rows<MibUnicastIpAddressRow>(GetUnicastIpAddressTable(Inet, out var ips), ips)
            .ToLookup(ip => ip.InterfaceLuid, ip => new IPAddress(ip.Ipv4Address));
        var active = new List<Ipv4Adapter>();
        foreach (var port in interfaces)
        {
            var row = Read(port.InterfaceLuid);
            if (row.InterfaceIndex != port.InterfaceIndex) throw new NetworkInformationException();
            if (row.OperStatus != (int)OperationalStatus.Up || row.InterfaceGuid == Guid.Empty) continue;
            active.Add(new(row.InterfaceGuid, row.InterfaceIndex, row.Type, row.Alias.ToString(),
                row.Description.ToString(), row.PhysicalAddress[..(int)row.PhysicalAddressLength].ToArray(),
                addresses[port.InterfaceLuid].ToArray()));
        }
        return active.ToArray();
    }

    internal static Ipv4Adapter[] Managed() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.Supports(NetworkInterfaceComponent.IPv4)
                && Guid.TryParse(n.Id, out var id) && id != Guid.Empty)
            .Select(n =>
            {
                var ip = n.GetIPProperties();
                return new Ipv4Adapter(Guid.Parse(n.Id), (uint)ip.GetIPv4Properties().Index, n.NetworkInterfaceType,
                    n.Name, n.Description, n.GetPhysicalAddress().GetAddressBytes(),
                    ip.UnicastAddresses.Select(a => a.Address).Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToArray());
            }).ToArray();

    internal static (int Index, string Description)? AssignedOwner(Guid id, IPAddress address)
    {
        if (id == Guid.Empty || address.AddressFamily != AddressFamily.InterNetwork) return null;
        try
        {
            Check(ConvertInterfaceGuidToLuid(in id, out ulong luid));
            var row = Read(luid);
            if (row.InterfaceGuid != id || row.OperStatus != (int)OperationalStatus.Up ||
                row.Type != NetworkInterfaceType.Wireless80211) return null;
            var ip = new MibUnicastIpAddressRow { AddressFamily = Inet, InterfaceLuid = luid,
                Ipv4Address = BitConverter.ToUInt32(address.GetAddressBytes()) };
            if (GetUnicastIpAddressEntry(ref ip) != 0 || ip.InterfaceIndex != row.InterfaceIndex) return null;
            using var wlan = new NativeWlanReadOnly();
            var description = row.Description.ToString();
            var port = new WifiDirectInterface(id, WifiDirectInterface.Identify(description, wlan.OperationMode(id)), true);
            return port.CanHost ? (checked((int)row.InterfaceIndex), description) : null;
        }
        catch (Exception e) when (e is NetworkInformationException or EntryPointNotFoundException)
        {
            var nic = WifiDirectInterface.FindAssigned(id, address);
            return nic is null ? null : (nic.GetIPProperties().GetIPv4Properties().Index, nic.Description);
        }
    }

    private static MibIfRow2 Read(ulong luid)
    {
        var row = new MibIfRow2 { InterfaceLuid = luid };
        Check(GetIfEntry2Ex(WithoutStatistics, ref row));
        if (row.InterfaceLuid != luid || row.PhysicalAddressLength > 32) throw new NetworkInformationException();
        return row;
    }

    private static T[] Rows<T>(uint error, nint table) where T : unmanaged
    {
        Check(error);
        try
        {
            // Both table headers have four bytes of padding before the first 64-bit aligned row.
            var rows = new T[Marshal.ReadInt32(table)];
            for (int i = 0; i < rows.Length; i++)
                rows[i] = Marshal.PtrToStructure<T>(table + 8 + i * Unsafe.SizeOf<T>());
            return rows;
        }
        finally { FreeMibTable(table); }
    }

    private static void Check(uint error)
    {
        if (error != 0) throw new NetworkInformationException((int)error);
    }

    [DllImport("iphlpapi.dll")] private static extern uint GetIpInterfaceTable(ushort family, out nint table);
    [DllImport("iphlpapi.dll")] private static extern uint GetUnicastIpAddressTable(ushort family, out nint table);
    [DllImport("iphlpapi.dll")] private static extern void FreeMibTable(nint table);
    [DllImport("iphlpapi.dll")] private static extern uint GetIfEntry2Ex(int level, ref MibIfRow2 row);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceGuidToLuid(in Guid id, out ulong luid);
    [DllImport("iphlpapi.dll")] private static extern uint GetUnicastIpAddressEntry(ref MibUnicastIpAddressRow address);
}
