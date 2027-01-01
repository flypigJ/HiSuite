using Microsoft.Win32;
using System.Security;

namespace CommShare.Desktop;

internal static class LoginConnection
{
    internal const string Argument = "--connect-at-login";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Entry = "CommShareLocal.AutoConnect";
    // Register the single file the user opened so future launches also verify its components.
    private static string Command
    {
        get
        {
            string? path = Environment.GetEnvironmentVariable("COMMSHARE_LOCAL_LAUNCHER");
            if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) ||
                !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
                path = Application.ExecutablePath;
            return $"\"{path}\" {Argument}";
        }
    }

    internal static bool Enabled
    {
        get
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey);
                return string.Equals(key?.GetValue(Entry) as string, Command, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException) { return false; }
        }
    }

    // Only an explicit click on the tray menu changes the current user's startup entry.
    internal static bool TrySet(bool enabled)
    {
        try
        {
            if (enabled && Command.Length > 260) return false;
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (enabled) key.SetValue(Entry, Command, RegistryValueKind.String);
            else if (string.Equals(key.GetValue(Entry) as string, Command, StringComparison.OrdinalIgnoreCase))
                key.DeleteValue(Entry, throwOnMissingValue: false);
            return Enabled == enabled;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException) { return false; }
    }
}
