using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

internal enum WifiDirectRole { Other, Owner, Client, Legacy }

// A vendor can give its physical station and its Wi-Fi Direct port nearly
// identical descriptions. An explicit operation mode always wins over a name.
internal readonly record struct WifiDirectInterface(Guid Id, WifiDirectRole Role, bool SupportsIPv4)
{
    private const uint GroupOwner = 0x20; // DOT11_OPERATION_MODE_WFD_GROUP_OWNER
    private const uint GroupClient = 0x40; // DOT11_OPERATION_MODE_WFD_CLIENT

    internal bool InUse => Role != WifiDirectRole.Other;
    internal bool CanHost => SupportsIPv4 && Role is WifiDirectRole.Owner or WifiDirectRole.Legacy;

    internal static WifiDirectRole Identify(string description, uint? operationMode) => operationMode switch
    {
        GroupOwner => WifiDirectRole.Owner,
        GroupClient => WifiDirectRole.Client,
        // Filter drivers append "-Npcap…", "-WFP…" or "-QoS…" to the real
        // adapter's name and have their own GUID. Never use a prefix match.
        null when Regex.IsMatch(description, @"\AMicrosoft Wi-Fi Direct Virtual Adapter(?: #[0-9]+)?\z") =>
            WifiDirectRole.Legacy,
        _ => WifiDirectRole.Other
    };

    internal static WifiDirectInterface Read(NetworkInterface nic)
    {
        if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 ||
            !Guid.TryParse(nic.Id, out var id) || id == Guid.Empty) return default;
        var role = Identify(nic.Description, NativeWlanReadOnly.OperationMode(id));
        return new(id, role, nic.Supports(NetworkInterfaceComponent.IPv4));
    }

    internal static Guid? FindOwner(IEnumerable<WifiDirectInterface> current, IReadOnlySet<Guid> previouslyUp, Guid? bound)
    {
        Guid? selected = null;
        foreach (var port in current)
        {
            if (!port.CanHost || previouslyUp.Contains(port.Id) || (bound.HasValue && port.Id != bound)) continue;
            if (selected.HasValue) return null;
            selected = port.Id;
        }
        return selected;
    }

    internal static NetworkInterface? FindAssigned(Guid id, IPAddress address)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => Guid.TryParse(n.Id, out var value) && value == id);
        return nic is not null && Read(nic).CanHost &&
            nic.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(address)) ? nic : null;
    }
}

internal static class NativeWlanReadOnly
{
    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr handle, in Guid id, uint opcode, IntPtr reserved, out uint size, out IntPtr data, out uint type);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr data);
    public sealed record Query(uint Error, uint? Value);
    internal static uint? OperationMode(Guid id) => Read(id, 12).Value; // wlan_intf_opcode_current_operation_mode

    public static Query Channel(string interfaceId)
    {
        if(!Guid.TryParse(interfaceId,out Guid id))return new(87,null);
        return Read(id, 8);
    }

    internal static int? WifiDirectRssi(Guid ownedGroup)
    {
        var sample = Read(ownedGroup, 0x10000102); // wlan_intf_opcode_rssi
        if (sample.Error != 0 || sample.Value is not uint raw) return null;
        int dbm = unchecked((int)raw);
        return dbm is >= -126 and <= -1 ? dbm : null;
    }

    private static Query Read(Guid id, uint opcode)
    {
        uint error=WlanOpenHandle(2,IntPtr.Zero,out _,out IntPtr handle);
        if(error!=0)return new(error,null);
        IntPtr data=IntPtr.Zero;
        try
        {
            error=WlanQueryInterface(handle,id,opcode,IntPtr.Zero,out uint size,out data,out _);
            return new(error,error==0 && size==4 && data!=IntPtr.Zero?unchecked((uint)Marshal.ReadInt32(data)):null);
        }
        finally {if(data!=IntPtr.Zero)WlanFreeMemory(data);WlanCloseHandle(handle,IntPtr.Zero);}
    }
}
