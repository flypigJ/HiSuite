using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HmsDiscovery;

internal static class HmsRuntime
{
    internal const string SdkVersion = "6.9.0.300";
    internal const string Requirement = "HMS Core " + SdkVersion + " 账号组件缺失或版本不匹配。仍可手动连接手机。";

    internal static nint LoadAccountSdk()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64) throw new InvalidDataException(Requirement);
        using var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HMSCoreService");
        string core = ServiceDirectory(service?.GetValue("ImagePath") as string);

        // Pin the three Huawei-signed x64 files as a set. Keep them open until
        // all checks and loads finish, including during a system SDK update.
        using var ipc = File.OpenRead(Path.Combine(core, "hmscore_ipcmessage.dll"));
        using var runtime = File.OpenRead(Path.Combine(core, "hmscore_base.dll"));
        using var account = File.OpenRead(Path.Combine(core, "kits", "com.huawei.account", "HWAccountSdk.dll"));
        if (Convert.ToHexString(SHA256.HashData(ipc)) != "9643A6BE4FABDFB347FBB7571F885A071480EBCA649D0D782D560328561795F0" ||
            Convert.ToHexString(SHA256.HashData(runtime)) != "7A72161CD506CC6A1241212CABE46797F39F4030EF66663B4109EBD788A8FF87" ||
            Convert.ToHexString(SHA256.HashData(account)) != "3502B6CA5AAA5C8B0E2E840D8C6D8B66B10B6293E3C571BC30EEC85A6871D61F")
            throw new InvalidDataException(Requirement);

        static nint Load(FileStream file) =>
            NativeLibrary.Load(file.Name, typeof(HmsRuntime).Assembly, DllImportSearchPath.System32);
        Load(ipc);
        Load(runtime);
        return Load(account);
    }

    internal static string ServiceDirectory(string? command)
    {
        const string name = "HMSCoreService.exe";
        string value = command?.Trim() ?? "";
        bool quoted = value.StartsWith('"');
        int start = quoted ? 1 : 0;
        int index = value.IndexOf(name, start, StringComparison.OrdinalIgnoreCase);
        int end = index + name.Length;
        if (index < start || (quoted && (end >= value.Length || value[end] != '"')))
            throw new InvalidDataException(Requirement);
        int after = end + start;
        if (after < value.Length && !char.IsWhiteSpace(value[after])) throw new InvalidDataException(Requirement);
        string path = value[start..end];
        if (!Path.IsPathFullyQualified(path) || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            !Path.GetFileName(path).Equals(name, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(Requirement);
        return Path.GetDirectoryName(Path.GetFullPath(path))!;
    }
}
