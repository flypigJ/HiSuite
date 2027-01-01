using System.Net;
using System.Net.Sockets;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace HwCommShare.Independent;

public sealed record WindowsDeviceInfo(string Name, string? Manufacturer, string? Model, string? Family, string? Sku)
{
    public static WindowsDeviceInfo Read()
    {
        string name = ComputerName();
        WindowsDeviceInfo raw;
        try
        {
            using var firmware = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            raw = new(name, ReadValue(firmware, "SystemManufacturer"), ReadValue(firmware, "SystemProductName"),
                ReadValue(firmware, "SystemFamily"), ReadValue(firmware, "SystemSKU"));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        {
            raw = new(name, null, null, null, null);
        }
        return raw;
    }

    public static string AdvertisedName() => ComputerName();

    // The NetBIOS name may be uppercased or truncated. Use the display casing that Windows
    // also supplies to its wireless display receiver, without a DNS suffix or a user name.
    public static string ComputerName()
    {
        try
        {
            string host = Dns.GetHostName();
            if (!string.IsNullOrWhiteSpace(host) && !host.Contains('.')) return host;
        }
        catch (SocketException) { }
        return Environment.MachineName;
    }

    // The wire field is a UTF-8 buffer including its trailing NUL. The default
    // matches the 128-byte SoftBus field; other protocols may use smaller slots.
    public static string ProtocolName(string? name, int maxBytes = 127)
    {
        if (maxBytes < 1) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        var result = new StringBuilder();
        int bytes = 0;
        foreach (Rune rune in (name ?? "").Trim().EnumerateRunes())
        {
            if (Rune.IsControl(rune)) continue;
            if (bytes + rune.Utf8SequenceLength > maxBytes) break;
            result.Append(rune);
            bytes += rune.Utf8SequenceLength;
        }
        return result.Length == 0 ? "Windows PC" : result.ToString();
    }

    private static string? ReadValue(RegistryKey? key, string name)
    {
        string? value = (key?.GetValue(name) as string)?.Trim();
        return string.IsNullOrWhiteSpace(value) ||
            value.Equals("To Be Filled By O.E.M.", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("Default string", StringComparison.OrdinalIgnoreCase) ? null : value;
    }
}
