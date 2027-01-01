using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;

namespace HmsDiscovery;

// Only the worker loads the SDK. Do not put account identifiers, session data
// or hashes in process arguments, stdout, logs or a reusable file.
public sealed class AccountSession : IDisposable
{
    private static readonly byte[] AnonymousDigest = SHA256.HashData("0"u8);
    private readonly byte[] digest = new byte[32];
    public string SdkVersion { get; private set; } = "";
    private AccountSession() { }
    internal AccountSession(ReadOnlySpan<byte> testDigest)
    {
        if (testDigest.Length != 32) throw new ArgumentException("Digest must be 32 bytes.", nameof(testDigest));
        testDigest.CopyTo(digest);
    }

    public bool IsValidNonAnonymous
    {
        get
        {
            bool anyNonZero = false;
            foreach (byte b in digest) anyNonZero |= b != 0;
            return anyNonZero && !CryptographicOperations.FixedTimeEquals(digest, AnonymousDigest);
        }
    }

    public bool MatchesAccountHashHex(string? hex64)
    {
        if (!IsValidNonAnonymous || hex64 is not { Length: 64 }) return false;
        Span<byte> candidate = stackalloc byte[32];
        try
        {
            if (Convert.FromHexString(hex64, candidate, out _, out int written) != System.Buffers.OperationStatus.Done || written != 32)
                return false;
            if (CryptographicOperations.FixedTimeEquals(candidate, AnonymousDigest)) return false;
            return CryptographicOperations.FixedTimeEquals(digest, candidate);
        }
        finally { CryptographicOperations.ZeroMemory(candidate); }
    }

    public byte[] ComputeTrustTag(ReadOnlySpan<byte> contextBytes)
    {
        if (!IsValidNonAnonymous) throw new InvalidOperationException("HMS account session is not valid.");
        return HMACSHA256.HashData(digest, contextBytes);
    }

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args is ["--self-test"]) return AccountChecks.Run();
        if (args is ["--check-trust"])
        {
            var snapshot = IncomingTrustVerifier.QueryTrustSnapshotAsync().GetAwaiter().GetResult();
            Console.WriteLine($"level={snapshot.Level} login={snapshot.LoginStatus?.ToString() ?? "unknown"} timeout={snapshot.TimedOut}");
            return snapshot.Level == AccountTrustLevel.Unavailable ? 1 : 0;
        }
        if (args is not ["--local-session", var handle] ||
            !long.TryParse(handle, out long h) || h <= 0) return 2;
        try
        {
            using var pipe = new AnonymousPipeClientStream(PipeDirection.Out, handle);
            var sdk = HmsAccount.Current;
            var hash = sdk.ReadDigest();
            try { pipe.Write(hash); }
            finally { CryptographicOperations.ZeroMemory(hash); }
            Console.WriteLine(sdk.Version);
            return 0;
        }
        catch (HmsLoginStatusException ex)
        {
            Console.Error.WriteLine(ex.Status.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return HmsAccountException.LoginFailure;
        }
        catch (Exception ex) { Console.Error.WriteLine(HmsAccount.Error(ex)); return 1; }
    }

    public static async Task<AccountSession> OpenAsync(CancellationToken token = default)
    {
        // The runtime hosts the isolated worker. Only the SDK can attest to the login.
        string assembly = typeof(AccountSession).Assembly.Location;
        string bundled = Path.Combine(AppContext.BaseDirectory, "dotnet.exe");
        string? currentDotnet = Environment.ProcessPath is { } proc &&
            string.Equals(Path.GetFileName(proc), "dotnet.exe", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(proc) ? proc : null;
        string host = File.Exists(bundled) ? bundled :
            currentDotnet ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        if (!File.Exists(host)) throw new HmsAccountException("请使用完整的便携包，或安装 x64 .NET 10 运行时。");
        using var pipe = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        var info = new ProcessStartInfo(host)
        {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true,
            StandardErrorEncoding = Encoding.UTF8, StandardOutputEncoding = Encoding.UTF8,
            WorkingDirectory = AppContext.BaseDirectory
        };
        info.ArgumentList.Add(assembly);
        info.ArgumentList.Add("--local-session");
        info.ArgumentList.Add(pipe.GetClientHandleAsString());
        using var child = StartWorker(info);
        pipe.DisposeLocalCopyOfClientHandle();
        using var time = CancellationTokenSource.CreateLinkedTokenSource(token);
        time.CancelAfter(TimeSpan.FromSeconds(8));
        var session = new AccountSession();
        try
        {
            var errors = child.StandardError.ReadToEndAsync(time.Token);
            var version = child.StandardOutput.ReadToEndAsync(time.Token);
            await child.WaitForExitAsync(time.Token);
            if (child.ExitCode != 0)
            {
                string message = (await errors).Trim();
                throw HmsAccountException.FromWorker(child.ExitCode, message);
            }
            await pipe.ReadExactlyAsync(session.digest, time.Token);
            session.SdkVersion = (await version).Trim();
            return session;
        }
        catch (Exception error)
        {
            session.Dispose();
            if (!child.HasExited) child.Kill();
            if (time.IsCancellationRequested && !token.IsCancellationRequested)
                throw new HmsAccountException("查询 HMS 登录状态超时。") { TimedOut = true };
            if (error is not (OperationCanceledException or HmsAccountException))
                throw new HmsAccountException("HMS 账号模块未能提供有效会话。", error);
            throw;
        }
    }

    private static Process StartWorker(ProcessStartInfo info)
    {
        try { return Process.Start(info) ?? throw new HmsAccountException("未能启动 HMS 账号模块。"); }
        catch (System.ComponentModel.Win32Exception ex) { throw new HmsAccountException("未能启动 HMS 账号模块。", ex); }
    }

    internal ReadOnlySpan<byte> Digest => digest;
    public async Task VerifyUnchangedAsync(CancellationToken token)
    {
        using var current = await OpenAsync(token);
        if (!CryptographicOperations.FixedTimeEquals(digest, current.digest))
            throw new HmsAccountException("扫描期间 HMS 账号发生变化，已丢弃匹配结果。");
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(digest);
}
