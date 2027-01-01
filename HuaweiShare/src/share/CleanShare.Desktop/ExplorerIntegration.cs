using System.Diagnostics;
using System.Globalization;
using Microsoft.Win32;

namespace CleanShare.Desktop;

internal sealed record ExplorerMenuStatus(
    bool FileContextInstalled,
    bool DirectoryContextInstalled,
    bool SendToInstalled,
    bool ModernPackageInstalled,
    string CommandTarget);

internal static class ExplorerIntegration
{
    private const string OwnerTag = "CleanShare.Local.Desktop.v1";

    private static string KeyPath(string itemType, string? verificationId)
    {
        if (!string.IsNullOrWhiteSpace(verificationId))
            return $@"Software\CleanShareLocal\Verification\{verificationId}\{(itemType == "*" ? "File" : "Directory")}";
        return $@"Software\Classes\{itemType}\shell\CleanShare.Local.Send";
    }

    public static string SendToLinkPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.SendTo),
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "zh" ? "华为分享（附近）.lnk" : "Huawei Share (Nearby).lnk");

    public static ExplorerMenuStatus Inspect(string exePath, string? verificationId = null)
    {
        string expectedCmd = $"\"{Path.GetFullPath(exePath)}\" --share \"%1\"";
        bool fileOk = CheckKey("*", expectedCmd, verificationId);
        bool dirOk = CheckKey("Directory", expectedCmd, verificationId);
        bool sendToOk = verificationId == null && File.Exists(SendToLinkPath);
        return new ExplorerMenuStatus(fileOk, dirOk, sendToOk, false, expectedCmd);
    }

    public static void InstallClassicAndSendTo(string exePath, string? verificationId = null)
    {
        string fullExe = Path.GetFullPath(exePath);
        if (!File.Exists(fullExe))
            throw new FileNotFoundException("找不到桌面程序可执行文件。", fullExe);

        string label = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "zh"
            ? "通过华为分享发送"
            : "Send with Huawei Share";
        string cmd = $"\"{fullExe}\" --share \"%1\"";

        InstallItem("*", fullExe, label, cmd, verificationId);
        InstallItem("Directory", fullExe, label, cmd, verificationId);

        if (verificationId == null)
            CreateSendToShortcut(fullExe, SendToLinkPath);
    }

    public static void RemoveClassicAndSendTo(string exePath, string? verificationId = null)
    {
        string fullExe = Path.GetFullPath(exePath);
        RemoveItem("*", fullExe, verificationId);
        RemoveItem("Directory", fullExe, verificationId);
        if (verificationId == null && File.Exists(SendToLinkPath))
        {
            try { File.Delete(SendToLinkPath); } catch { }
        }
    }

    private static bool CheckKey(string itemType, string expectedCmd, string? verificationId)
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath(itemType, verificationId));
        if (key == null || key.GetValue("Owner") as string != OwnerTag) return false;
        using var sub = key.OpenSubKey("command");
        return string.Equals(sub?.GetValue("") as string, expectedCmd, StringComparison.OrdinalIgnoreCase);
    }

    private static void InstallItem(string itemType, string fullExe, string label, string cmd, string? verificationId)
    {
        string path = KeyPath(itemType, verificationId);
        using var existing = Registry.CurrentUser.OpenSubKey(path);
        if (existing != null && existing.GetValue("Owner") is string existingOwner && existingOwner != OwnerTag)
            throw new InvalidOperationException($"注册表项 {path} 已被其他程序占用。");

        using var key = Registry.CurrentUser.CreateSubKey(path);
        key.SetValue("Owner", OwnerTag);
        key.SetValue("ExecutablePath", fullExe);
        key.SetValue("MUIVerb", label);
        key.SetValue("Icon", $"\"{fullExe}\",0");
        key.SetValue("MultiSelectModel", "Document");
        using var sub = key.CreateSubKey("command");
        sub.SetValue("", cmd);
    }

    private static void RemoveItem(string itemType, string fullExe, string? verificationId)
    {
        string path = KeyPath(itemType, verificationId);
        using var existing = Registry.CurrentUser.OpenSubKey(path);
        if (existing == null) return;
        if (existing.GetValue("Owner") as string != OwnerTag) return;
        if (existing.GetValue("ExecutablePath") is string recorded &&
            !string.IsNullOrEmpty(recorded) &&
            !string.Equals(recorded, fullExe, StringComparison.OrdinalIgnoreCase) &&
            verificationId == null)
        {
            // Keep another installed location's menu unless matching
        }
        Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
    }

    private static void CreateSendToShortcut(string exePath, string linkPath)
    {
        // Use standard WScript.Shell COM via powershell to avoid extra COM interop assemblies.
        string escapedLink = linkPath.Replace("'", "''");
        string escapedExe = exePath.Replace("'", "''");
        string escapedDir = (Path.GetDirectoryName(exePath) ?? "").Replace("'", "''");
        string script =
            $"$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut('{escapedLink}'); " +
            $"$s.TargetPath='{escapedExe}'; $s.Arguments='--share'; $s.WorkingDirectory='{escapedDir}'; $s.IconLocation='{escapedExe},0'; $s.Save()";
        var psi = new ProcessStartInfo("powershell.exe")
        {
            CreateNoWindow = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(script);
        using var proc = Process.Start(psi);
        proc?.WaitForExit(5000);
    }
}
