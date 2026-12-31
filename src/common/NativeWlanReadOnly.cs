using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

internal static class NativeWlanReadOnly
{
    private const uint CurrentOperationMode = 12; // wlan_intf_opcode_current_operation_mode
    private const uint GroupOwnerMode = 0x20; // DOT11_OPERATION_MODE_WFD_GROUP_OWNER
    private const uint GroupClientMode = 0x40; // DOT11_OPERATION_MODE_WFD_CLIENT
    private const string LegacyAdapterPrefix = "Microsoft Wi-Fi Direct Virtual Adapter";

    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr handle, in Guid id, uint opcode, IntPtr reserved, out uint size, out IntPtr data, out uint type);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr data);
    public sealed record Query(uint Error, uint? Value);

    internal static bool IsWifiDirectGroup(NetworkInterface nic) =>
        HasLegacyDescription(nic.Description) || ReadMode(nic) is GroupOwnerMode or GroupClientMode;

    internal static bool IsWifiDirectGroupOwner(NetworkInterface nic) =>
        IsWifiDirectGroupOwner(nic.Description, ReadMode(nic));

    internal static bool IsWifiDirectGroupOwner(string description, uint? mode) =>
        mode == GroupOwnerMode || (mode != GroupClientMode && HasLegacyDescription(description));

    private static bool HasLegacyDescription(string description) =>
        description.StartsWith(LegacyAdapterPrefix, StringComparison.Ordinal);

    private static uint? ReadMode(NetworkInterface nic) =>
        nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && Guid.TryParse(nic.Id, out Guid id)
            ? Read(id, CurrentOperationMode).Value
            : null;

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
