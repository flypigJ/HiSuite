using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace HiSuite;

internal static class DesktopRuntime
{
    // Microsoft.WindowsDesktop.App win-x64 from Microsoft's .NET 10 releases.json.
    internal const string Version = "10.0.15";
    const string Name = "windowsdesktop-runtime-" + Version + "-win-x64.exe";
    const string Url = "https://builds.dotnet.microsoft.com/dotnet/WindowsDesktop/" + Version + "/" + Name;
    const string Sha512 = "f838960962172f1a769c49fa600e6f60f56f8d08a28e3cb878890ffc2e3a7a2e1b65697588e23efa767b8b8e8523ec01f55e875120507dde16d9a0869102dab3";
    const int Limit = 100 * 1024 * 1024;

    internal static bool Installed
    {
        get
        {
            const string key = @"SOFTWARE\dotnet\Setup\InstalledVersions\x64";
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
            using var dotnet = machine.OpenSubKey(key);
            var root = dotnet?.GetValue("InstallLocation") as string;
            return HasRuntime(string.IsNullOrWhiteSpace(root)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet") : root);
        }
    }

    internal static bool HasRuntime(string root)
    {
        bool Has(string component, string binary)
        {
            string shared = Path.Combine(root, "shared", component);
            return Directory.Exists(shared) && Directory.EnumerateDirectories(shared, "10.0.*")
                .Any(dir => System.Version.TryParse(Path.GetFileName(dir), out var v) &&
                    v.Major == 10 && v.Minor == 0 && v.Build >= 0 && File.Exists(Path.Combine(dir, binary)));
        }
        return File.Exists(Path.Combine(root, "dotnet.exe")) &&
            Has("Microsoft.WindowsDesktop.App", "System.Windows.Forms.dll") && Has("Microsoft.NETCore.App", "coreclr.dll");
    }

    internal static async Task DownloadAsync(string path, CancellationToken token)
    {
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromMinutes(5), MaxResponseContentBufferSize = Limit
        };
        using var response = await client.GetAsync(Url, HttpCompletionOption.ResponseContentRead, token);
        if (response.StatusCode != HttpStatusCode.OK) throw new IOException("无法从微软下载运行时，请检查网络后重试。");
        token.ThrowIfCancellationRequested();
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await response.Content.CopyToAsync(file);
    }

    internal static void Verify(Stream file)
    {
        using var hash = SHA512.Create();
        if (!string.Equals(BitConverter.ToString(hash.ComputeHash(file)).Replace("-", ""), Sha512, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(".NET 桌面运行时校验失败，请重新下载。");
    }

    // The caller asks for permission first. Never run an unverified or substituted installer.
    internal static async Task InstallAsync(Action launching, CancellationToken token)
    {
        if (Installed) return;
        string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "HiSuiteLocal-Runtime-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, Name);
        try
        {
            await DownloadAsync(path, token);
            using var locked = File.OpenRead(path);
            Verify(locked);
            token.ThrowIfCancellationRequested();
            launching();
            using var setup = Process.Start(new ProcessStartInfo(path) { UseShellExecute = false, WorkingDirectory = folder })
                ?? throw new IOException("无法启动 .NET 桌面运行时安装向导。");
            setup.WaitForExit();
            if (!Installed)
                throw new IOException("未检测到 .NET 10 桌面运行时 (x64)。请完成微软安装向导后重试。");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new IOException("下载 .NET 桌面运行时超时，请检查网络后重试。");
        }
        finally
        {
            try { File.Delete(path); Directory.Delete(folder); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
