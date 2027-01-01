using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace HmsDiscovery;

// Both sharing entry points use the Windows installation as one unit.
// Never combine a system SDK with another application's private runtime.
internal static class HmsRuntime
{
    internal const string Requirement = "HMS Core 账号组件未就绪。";

    internal static (nint Handle, string Version) LoadAccountSdk(bool systemOnly)
    {
        // The shared worker's --system-sdk option and its default are identical here.
        if (!Environment.Is64BitProcess) throw new InvalidDataException(Requirement);
        using var registration = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HMSCoreService");
        string servicePath = ServicePath(registration?.GetValue("ImagePath") as string);
        using var service = File.OpenRead(servicePath);
        if (!HuaweiSignature.IsValid(service)) throw new InvalidDataException(Requirement);
        string core = Path.GetDirectoryName(servicePath)!;

        // Keep all files open until the verified set has been loaded. No
        // library is initialized if any component is missing or incompatible.
        using var ipc = File.OpenRead(Path.Combine(core, "hmscore_ipcmessage.dll"));
        using var runtime = File.OpenRead(Path.Combine(core, "hmscore_base.dll"));
        using var account = File.OpenRead(Path.Combine(core, "kits", "com.huawei.account", "HWAccountSdk.dll"));
        Version version = VerifySet(ipc, runtime, account);
        static nint Load(FileStream file) =>
            NativeLibrary.Load(file.Name, typeof(HmsRuntime).Assembly, DllImportSearchPath.System32);
        Load(ipc);
        Load(runtime);
        return (Load(account), version.ToString());
    }

    // Only a local, fully qualified service executable is an installation
    // source. Arguments to the Windows service are never used or executed.
    internal static string ServicePath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            throw new FileNotFoundException(Requirement);
        const string name = "HMSCoreService.exe";
        string value = command.Trim();
        int start = value.StartsWith('"') ? 1 : 0;
        int index = value.IndexOf(name, start, StringComparison.OrdinalIgnoreCase);
        int end = index + name.Length;
        if (index < start || (start == 1 && (end >= value.Length || value[end] != '"')))
            throw new InvalidDataException(Requirement);
        int afterPath = end + start;
        if (afterPath < value.Length && !char.IsWhiteSpace(value[afterPath]))
            throw new InvalidDataException(Requirement);
        string path = value[start..end];
        if (!Path.IsPathFullyQualified(path) || path[1] != ':' || !char.IsAsciiLetter(path[0]) ||
            !Path.GetFileName(path).Equals(name, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(Requirement);
        return Path.GetFullPath(path);
    }

    internal static Version VerifySet(FileStream ipc, FileStream runtime, FileStream account)
    {
        static Version Read(FileStream file)
        {
            if (!HuaweiSignature.IsValid(file)) throw new InvalidDataException(Requirement);
            var info = FileVersionInfo.GetVersionInfo(file.Name);
            return new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
        }
        Version sdk = Read(account);
        if (!Compatible(sdk, Read(ipc)) || !Compatible(sdk, Read(runtime)))
            throw new InvalidDataException(Requirement);
        return sdk;
    }

    // Servicing revisions may differ. Select a single release family without
    // freezing the version installed on the development machine.
    internal static bool Compatible(Version sdk, Version component) =>
        sdk.Major > 0 && sdk.Major == component.Major && sdk.Minor == component.Minor;
}
