using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace CommShare.Desktop;

internal static class NpcapSetup
{
    private const string Installer = "https://npcap.com/dist/npcap-" + DriverText.Version + ".exe";
    private const string Sha256 = "682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6";

    internal static bool Installed
    {
        get
        {
            string system = Environment.SystemDirectory;
            return File.Exists(Path.Combine(system, "Npcap", "wpcap.dll")) &&
                File.Exists(Path.Combine(system, "Npcap", "Packet.dll")) &&
                Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap", "Start", null)
                    is >= 0 and < 4;
        }
    }

    internal static async Task<bool> InstallAsync(IWin32Window owner, Action<string> status, CancellationToken token)
    {
        if (Installed) return true;
        var text = DriverText.Current;
        var page = text.CreatePage(out var download);
        if (TaskDialog.ShowDialog(owner, page) != download) return false;

        status(text.Downloading);
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(60),
            MaxResponseContentBufferSize = 4 * 1024 * 1024
        };
        byte[] data = await client.GetByteArrayAsync(Installer, token);
        if (Convert.ToHexString(SHA256.HashData(data)) != Sha256)
            throw new InvalidDataException("Npcap 下载校验失败。");
        var folder = Directory.CreateTempSubdirectory("CommShare-Npcap-");
        string path = Path.Combine(folder.FullName, $"npcap-{DriverText.Version}.exe");
        try
        {
            await using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                await output.WriteAsync(data, token);
            // Keep the verified file read-locked until Windows has opened it.
            using var locked = File.OpenRead(path);
            if (Convert.ToHexString(await SHA256.HashDataAsync(locked, token)) != Sha256)
                throw new InvalidDataException("Npcap 安装包校验失败。");
            token.ThrowIfCancellationRequested();
            status(text.Setup);
            using var setup = await Task.Run(() => Process.Start(new ProcessStartInfo(path)
            {
                UseShellExecute = true, WorkingDirectory = folder.FullName
            }), token) ?? throw new IOException("无法运行 Npcap 安装向导。");
            await setup.WaitForExitAsync(token);
            if (Installed) return true;
            status(text.Missing);
            return false;
        }
        finally
        {
            try { File.Delete(path); folder.Delete(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
