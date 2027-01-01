using System.Net;
using System.Runtime.InteropServices;

namespace HwCommShare.RawIp;

/// <summary>
/// Allocation-free, sub-millisecond iphlpapi.dll interface status and IPv4 DAD
/// checks, replacing NetworkInterface.GetAllNetworkInterfaces() (~200ms/call).
/// </summary>
internal static class FastInterfaceCheck
{
    private const int IfOperStatusUp = 1;
    private const int IpDadStatePreferred = 4;

    internal static bool Exists(Guid interfaceId)
    {
        Guid guid = interfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0) return false;
        var row = new MibIfRow2 { InterfaceLuid = luid };
        return GetIfEntry2(ref row) == 0;
    }

    internal static bool IsOperUp(Guid interfaceId)
    {
        Guid guid = interfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0) return false;
        return IsOperUpLuid(luid);
    }

    internal static bool IsOperUpLuid(ulong luid)
    {
        var row = new MibIfRow2 { InterfaceLuid = luid };
        return GetIfEntry2(ref row) == 0 && row.OperStatus == IfOperStatusUp;
    }

    internal static uint GetIpv4InterfaceMetric(ulong luid)
    {
        var row = new MibIpInterfaceRow { Family = 2, InterfaceLuid = luid };
        return GetIpInterfaceEntry(ref row) == 0 ? row.Metric : 0;
    }

    internal static bool IsAddressPreferredAndUp(Guid interfaceId, IPAddress address)
    {
        Guid guid = interfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0) return false;
        var ifRow = new MibIfRow2 { InterfaceLuid = luid };
        if (GetIfEntry2(ref ifRow) != 0 || ifRow.OperStatus != IfOperStatusUp) return false;
        return IsUnicastPreferred(luid, address);
    }

    internal static bool IsTunnelReady(Guid interfaceId, uint interfaceIndex, IPAddress address)
    {
        Guid guid = interfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0) return false;
        var ifRow = new MibIfRow2 { InterfaceLuid = luid };
        if (GetIfEntry2(ref ifRow) != 0 || ifRow.OperStatus != IfOperStatusUp) return false;
        var addrRow = new MibUnicastIpAddressRow
        {
            AddressFamily = 2,
            Ipv4Address = BitConverter.ToUInt32(address.GetAddressBytes()),
            InterfaceLuid = luid,
            InterfaceIndex = interfaceIndex
        };
        return GetUnicastIpAddressEntry(ref addrRow) == 0 && addrRow.DadState == IpDadStatePreferred;
    }

    internal static unsafe string? TryGetInterfaceAlias(Guid interfaceId)
    {
        Guid guid = interfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0) return null;
        char* alias = stackalloc char[257];
        return ConvertInterfaceLuidToAlias(ref luid, alias, 257) == 0 ? new string(alias) : null;
    }

    private static bool IsUnicastPreferred(ulong luid, IPAddress address)
    {
        var addrRow = new MibUnicastIpAddressRow
        {
            AddressFamily = 2,
            Ipv4Address = BitConverter.ToUInt32(address.GetAddressBytes()),
            InterfaceLuid = luid
        };
        return GetUnicastIpAddressEntry(ref addrRow) == 0 && addrRow.DadState == IpDadStatePreferred;
    }

    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceGuidToLuid(ref Guid interfaceGuid, out ulong interfaceLuid);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern unsafe uint ConvertInterfaceLuidToAlias(ref ulong interfaceLuid, char* interfaceAlias, nint length);
    [DllImport("iphlpapi.dll")] private static extern uint GetIfEntry2(ref MibIfRow2 row);
    [DllImport("iphlpapi.dll")] private static extern uint GetIpInterfaceEntry(ref MibIpInterfaceRow row);
    [DllImport("iphlpapi.dll")] private static extern uint GetUnicastIpAddressEntry(ref MibUnicastIpAddressRow row);
}
