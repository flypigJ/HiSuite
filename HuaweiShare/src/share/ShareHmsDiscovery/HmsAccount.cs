using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HmsDiscovery;

internal sealed class HmsComponentException() : IOException(HmsRuntime.Requirement);

internal sealed class HmsLoginStatusException(uint status, string message) : IOException(message)
{
    internal uint Status { get; } = status;
}

// Only local account verification is used by nearby discovery. Remote sharing
// links this SDK loader separately and requires an explicit sign-in action.
internal sealed class HmsAccount
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint LoginStatus();
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
    private delegate uint AccountChanged(string uid);

    private readonly LoginStatus loggedIn;
    private readonly AccountChanged changed;
    internal nint Library { get; }
    internal string Version { get; }
    private static readonly Lazy<HmsAccount> Instance = new(() => new HmsAccount());

    private HmsAccount(bool systemOnly = false)
    {
        (Library, Version) = HmsRuntime.LoadAccountSdk(systemOnly);
        nint handle = Library;
        loggedIn = Marshal.GetDelegateForFunctionPointer<LoginStatus>(NativeLibrary.GetExport(handle, "IsAccountLoggedIn"));
        changed = Marshal.GetDelegateForFunctionPointer<AccountChanged>(NativeLibrary.GetExport(handle, "HasAccountChanged"));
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

    // A diagnostic reads only the supported SDK login status. It neither
    // retrieves an account identifier nor requests application authorization.
    internal static int CheckLoginStatus(bool systemOnly)
    {
        try
        {
            var sdk = systemOnly ? new HmsAccount(systemOnly: true) : Current;
            var clock = Stopwatch.StartNew();
            uint status = sdk.loggedIn();
            Console.WriteLine($"HMS SDK {sdk.Version} · IsAccountLoggedIn={status} · {clock.ElapsedMilliseconds} ms");
            return status == 0 ? 0 : status == 9 ? 9 : 1;
        }
        catch (Exception ex) { Console.Error.WriteLine(Error(ex)); return 1; }
    }

    internal void VerifyLogin()
    {
        uint status = loggedIn();
        if (status == 9)
            throw new HmsLoginStatusException(status, $"HMS 官方 SDK {Version} 返回 9，暂时无法确认登录状态。附近分享可手动接收。");
        if (status != 0) throw new HmsLoginStatusException(status, $"HMS 官方 SDK {Version} 返回 {status}，请检查登录状态。");
    }

    internal string VerifiedAccount()
    {
        VerifyLogin();
        using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Huawei\HMS Core\HWID");
        return SelectAccount(key?.GetValueNames() ?? [], 0, n => changed(n))
            ?? throw new IOException("HMS 找不到唯一可用的账号记录，已停止账号匹配。");
    }

    internal byte[] ReadDigest()
    {
        var account = VerifiedAccount();
        Span<byte> uid = stackalloc byte[32];
        try { return SHA256.HashData(uid[..Encoding.ASCII.GetBytes(account, uid)]); }
        finally { CryptographicOperations.ZeroMemory(uid); }
    }

    internal static string Error(Exception error) => error switch
    {
        FileNotFoundException or DirectoryNotFoundException => HmsRuntime.Requirement,
        InvalidDataException => HmsRuntime.Requirement + "请检查账号组件的版本和完整性。",
        IOException when error.Message.StartsWith("HMS ", StringComparison.Ordinal) => error.Message,
        _ => $"HMS 账号 SDK 不可用（{error.GetType().Name}）。"
    };
}
