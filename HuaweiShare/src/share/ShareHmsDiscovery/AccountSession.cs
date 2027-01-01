using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;

namespace HmsDiscovery;

// Only the worker loads the SDK. Do not put account identifiers, session data
// or hashes in process arguments, stdout, logs or a reusable file.
public sealed class AccountSession : IDisposable
{
    // Exit 1 already means a generic worker failure. Keep an explicit SDK logout distinct.
    private const int SignedOutExitCode = 10;
    private static readonly byte[] AnonymousDigest = SHA256.HashData("0"u8);
    private readonly byte[] digest = new byte[32];
    public string SdkVersion { get; private set; } = "";
    private AccountSession() { }
    internal AccountSession(ReadOnlySpan<byte> sourceDigest)
    {
        if (sourceDigest.Length != 32) throw new ArgumentException("Digest must be 32 bytes.", nameof(sourceDigest));
        sourceDigest.CopyTo(digest);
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
        if (args is ["--check-login"] or ["--check-login", "--system-sdk"])
        {
            return HmsAccount.CheckLoginStatus(args.Length == 2);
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
        catch (Exception ex)
        {
            Console.Error.WriteLine(HmsAccount.Error(ex));
            return ex switch
            {
                HmsLoginStatusException { Status: 1 } => SignedOutExitCode,
                HmsLoginStatusException { Status: 9 } => 9,
                FileNotFoundException or DirectoryNotFoundException or InvalidDataException => 3,
                _ => 1
            };
        }
    }

    public static async Task<AccountSession> OpenAsync(CancellationToken token = default)
    {
        // Run our own isolated apphost and respect the service's access decision.
        string host = Path.Combine(AppContext.BaseDirectory, "HmsDiscovery.exe");
        if (!File.Exists(host)) throw new IOException("未找到本地账号模块，请使用完整的便携包。");
        using var pipe = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        var info = new ProcessStartInfo(host)
        {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true,
            StandardErrorEncoding = Encoding.UTF8, StandardOutputEncoding = Encoding.UTF8,
            WorkingDirectory = AppContext.BaseDirectory
        };
        info.ArgumentList.Add("--local-session");
        info.ArgumentList.Add(pipe.GetClientHandleAsString());
        using var child = Process.Start(info) ?? throw new IOException("未能启动 HMS 账号模块。");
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
                if (!message.StartsWith("HMS ", StringComparison.Ordinal))
                    throw new IOException("HMS SDK 不可用，请检查运行环境和账号登录状态。");
                if (child.ExitCode == SignedOutExitCode) throw new HmsLoginStatusException(1, message);
                if (child.ExitCode == 9) throw new HmsLoginStatusException(9, message);
                if (child.ExitCode == 3) throw new HmsComponentException();
                throw new IOException(message);
            }
            await pipe.ReadExactlyAsync(session.digest, time.Token);
            session.SdkVersion = (await version).Trim();
            return session;
        }
        catch
        {
            session.Dispose();
            if (!child.HasExited) child.Kill();
            if (time.IsCancellationRequested && !token.IsCancellationRequested) throw new IOException("查询 HMS 登录状态超时。");
            throw;
        }
    }

    internal ReadOnlySpan<byte> Digest => digest;
    internal async Task VerifyUnchangedAsync(CancellationToken token)
    {
        using var current = await OpenAsync(token);
        if (!CryptographicOperations.FixedTimeEquals(digest, current.digest))
            throw new IOException("扫描期间 HMS 账号发生变化，已丢弃匹配结果。");
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(digest);
}
