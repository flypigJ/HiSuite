using System.Runtime.InteropServices;
using Windows.Networking.Connectivity;

internal static class WifiConnectivity
{
    // Check the station that actually owns the IPv4 default. The global
    // Internet profile can be our own tunnel, a proxy or Wi-Fi Direct.
    internal static bool IsRestricted(Guid adapter)
    {
        try
        {
            foreach (var profile in NetworkInformation.GetConnectionProfiles())
            {
                if (profile.IsWlanConnectionProfile && profile.NetworkAdapter?.NetworkAdapterId == adapter &&
                    profile.GetNetworkConnectivityLevel() is NetworkConnectivityLevel.LocalAccess
                        or NetworkConnectivityLevel.ConstrainedInternetAccess)
                    return true;
            }
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException or InvalidOperationException) { }
        return false;
    }
}
