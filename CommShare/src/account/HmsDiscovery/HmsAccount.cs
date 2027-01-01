using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HmsDiscovery;

// Read-only local HMS session. No authorization code, stored account payload,
// cloud request or long-lived identifier is required for nearby discovery.
internal sealed class HmsAccount
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint LoginStatus();
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
    private delegate uint AccountChanged(string uid);

    private readonly LoginStatus loggedIn;
    private readonly AccountChanged changed;
    internal string Version { get; }
    private static readonly Lazy<HmsAccount> Instance = new(() => new HmsAccount());

    private HmsAccount()
    {
        nint handle = HmsRuntime.LoadAccountSdk();
        loggedIn = Marshal.GetDelegateForFunctionPointer<LoginStatus>(NativeLibrary.GetExport(handle, "IsAccountLoggedIn"));
        changed = Marshal.GetDelegateForFunctionPointer<AccountChanged>(NativeLibrary.GetExport(handle, "HasAccountChanged"));
        Version = HmsRuntime.SdkVersion;
    }

    internal static HmsAccount Current => Instance.Value;

    internal static string? SelectAccount(IEnumerable<string> names, uint status, Func<string, uint> check)
    {
        if (status != 0) return null;
        var accounts = names.Where(n => n.Length is >= 6 and <= 32 && n.All(char.IsAsciiDigit))
            .Where(n => check(n) == 0).Take(2).ToArray();
        if (accounts.Length != 1) return null;
        if (check("9999999999999999999") != 11 || check(accounts[0]) != 0) return null;
        return accounts[0];
    }

    internal byte[] ReadDigest()
    {
        uint status = loggedIn();
        if (status != 0) throw new HmsLoginStatusException(status);
        using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Huawei\HMS Core\HWID");
        var account = SelectAccount(key?.GetValueNames() ?? [], status, n => changed(n))
            ?? throw new IOException("HMS 找不到唯一可用的账号记录，已停止账号匹配。");
        Span<byte> uid = stackalloc byte[32];
        try { return SHA256.HashData(uid[..Encoding.ASCII.GetBytes(account, uid)]); }
        finally { CryptographicOperations.ZeroMemory(uid); }
    }

    internal static string Error(Exception error) => error switch
    {
        InvalidDataException or FileNotFoundException or DirectoryNotFoundException => HmsRuntime.Requirement,
        IOException when error.Message.StartsWith("HMS ", StringComparison.Ordinal) => error.Message,
        _ => $"HMS 账号 SDK 不可用（{error.GetType().Name}）。"
    };
}
