using System.ComponentModel;
using System.Runtime.InteropServices;
using HwCommShare.RawIp;

namespace CommShare.Desktop;

internal static class WindowsUplink
{
    internal static Task<UplinkState> ReadAsync(CancellationToken token) => Task.Run(() =>
    {
        try
        {
            // No owned Direct link or tunnel exists yet. Use the same Windows
            // route and proxy-TUN classification as the running session.
            var network = InternetSelection.Inspect(Guid.Empty, 0, WifiConnectivity.IsRestricted);
            return network.Alternative switch
            {
                AlternativeInternet.Online => UplinkState.Online,
                AlternativeInternet.LimitedWifi => UplinkState.WifiPending,
                // IP Helper can list virtual Wi-Fi interfaces as up with the station disconnected.
                AlternativeInternet.None when WifiJoining() ?? network.Wifi.Count > 0 => UplinkState.WifiPending,
                AlternativeInternet.None => UplinkState.Disconnected,
                _ => UplinkState.Unknown
            };
        }
        catch (Exception ex) when (ex is Win32Exception or COMException or UnauthorizedAccessException)
        {
            return UplinkState.Unknown;
        }
    }, token);

    // WLAN AutoConfig may already be associating before IP Helper sees an
    // active adapter. Only read interface states, never scan SSIDs or BSSIDs.
    private static bool? WifiJoining()
    {
        if (WlanOpenHandle(2, 0, out _, out var handle) != 0) return null;
        try
        {
            if (WlanEnumInterfaces(handle, 0, out var list) != 0) return null;
            try
            {
                int count = Marshal.ReadInt32(list);
                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<InterfaceInfo>(list + 8 + i * Marshal.SizeOf<InterfaceInfo>());
                    if (info.State is 1 or 5 or 6 or 7) return true; // connected, associating, discovering, authenticating
                }
                return false;
            }
            finally { WlanFreeMemory(list); }
        }
        finally { WlanCloseHandle(handle, 0); }
    }

    [StructLayout(LayoutKind.Explicit, Size = 532)]
    private struct InterfaceInfo
    {
        [FieldOffset(528)] internal int State; // GUID + WCHAR[256]
    }

    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint version, nint reserved, out uint negotiated, out nint handle);
    [DllImport("wlanapi.dll")] private static extern uint WlanEnumInterfaces(nint handle, nint reserved, out nint list);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(nint data);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(nint handle, nint reserved);
}
