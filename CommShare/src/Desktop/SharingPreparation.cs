using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;

namespace CommShare.Desktop;

// Both the portable and directory builds run the same desktop apphost.
// Only its preparation entry point requests elevation, never the tray itself.
internal static class SharingPreparation
{
    internal const string Argument = "--prepare-sharing";
    internal static string Script => Path.Combine(AppContext.BaseDirectory, "Prepare.ps1");
    private static string App => Path.Combine(AppContext.BaseDirectory, "CommShare.exe");

    internal static ProcessStartInfo Request(Guid ticket, FileStream script)
    {
        string digest = Convert.ToHexString(SHA256.HashData(script));
        if (Environment.GetEnvironmentVariable("COMMSHARE_PREPARE_SHA256") is { } expected && digest != expected)
            throw new InvalidDataException("共享组件已更改，请退出后重新打开 CommShare。");

        using var identity = WindowsIdentity.GetCurrent();
        return new ProcessStartInfo(App)
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory,
            ArgumentList = { Argument, ticket.ToString("N"), Environment.ProcessId.ToString(CultureInfo.InvariantCulture),
                identity.User!.Value, digest }
        };
    }

    // Accept no command, executable or script path from the caller.
    internal static int Run(string[] args)
    {
        if (args is not [Argument, var token, var pid, var sid, var digest] ||
            !Guid.TryParseExact(token, "N", out var ticket) || ticket == Guid.Empty ||
            !int.TryParse(pid, NumberStyles.None, CultureInfo.InvariantCulture, out int ownerId) ||
            ownerId <= 0 || ownerId == Environment.ProcessId || digest.Length != 64) return 4;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User?.Value != sid ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 4;
            using var owner = Process.GetProcessById(ownerId);
            using var self = Process.GetCurrentProcess();
            if (owner.SessionId != self.SessionId ||
                !string.Equals(owner.MainModule?.FileName, App, StringComparison.OrdinalIgnoreCase)) return 4;

            using var script = File.OpenRead(Script);
            if (Convert.ToHexString(SHA256.HashData(script)) != digest || owner.HasExited) return 4;
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell/v1.0/powershell.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
                ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                    Script, "-Ticket", ticket.ToString("N"), "-OwnerPid", pid, "-OwnerSid", sid }
            };
            using var worker = Process.Start(start);
            if (worker == null) return 1;
            HwCommShare.Independent.MemoryTrimmer.TrimWorkingSet();
            worker.WaitForExit();
            return worker.ExitCode;
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException
            or ArgumentException or InvalidOperationException or System.Security.SecurityException)
        {
            return 1;
        }
    }
}
