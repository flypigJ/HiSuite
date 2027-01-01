using System;
using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace HwCommShare.Independent;

public sealed record LocalIdentity(int Version, string DeviceId, string Uuid, DateTimeOffset CreatedUtc)
{
    // SoftBus UUID is a 64-character identifier, not a 36-character RFC4122 GUID.
    // Derive our own stable wire identity without rewriting legacy DPAPI state or paired keys.
    [JsonIgnore]
    public string SoftBusUuid => Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
        "HwCommShare.Independent/SoftBus-UUID/v1\0" + DeviceId + "\0" + Uuid))).ToLowerInvariant();
}

/// <summary>Own identity only. Creating an identity establishes no peer trust.</summary>
public sealed class IndependentIdentityStore
{
    private const int FormatVersion = 1;
    private const int MaximumFileBytes = 8192;
    private const int MaximumPlaintextBytes = 1024;
    private static readonly byte[] Magic = "HWI1"u8.ToArray();
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    public string IdentityPath { get; }

    public IndependentIdentityStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        IdentityPath = Path.Combine(Path.GetFullPath(directory), "identity.dpapi");
    }

    public LocalIdentity GetOrCreateIdentity()
    {
        EnsureWindows();
        if (File.Exists(IdentityPath))
            return ReadIdentity();

        Directory.CreateDirectory(Path.GetDirectoryName(IdentityPath)!);
        var identity = new LocalIdentity(FormatVersion,
            Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
            Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow);
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(identity, JsonOptions);
        byte[] ciphertext;
        try
        {
            ciphertext = UserDataProtection.Protect(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        byte[] envelope = new byte[12 + ciphertext.Length];
        Magic.CopyTo(envelope, 0);
        BinaryPrimitives.WriteInt32LittleEndian(envelope.AsSpan(4), FormatVersion);
        BinaryPrimitives.WriteInt32LittleEndian(envelope.AsSpan(8), ciphertext.Length);
        ciphertext.CopyTo(envelope, 12);
        if (envelope.Length > MaximumFileBytes)
            throw new InvalidDataException("Protected identity exceeds the size limit.");

        string temporaryPath = IdentityPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(envelope);
                stream.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(temporaryPath, IdentityPath, overwrite: false);
            }
            catch (IOException) when (File.Exists(IdentityPath))
            {
                // Another process published its complete identity first.
                return ReadIdentity();
            }
            return ReadIdentity();
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }

    public LocalIdentity ReadIdentity()
    {
        EnsureWindows();
        byte[] envelope;
        using (var stream = new FileStream(IdentityPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (stream.Length < 13 || stream.Length > MaximumFileBytes)
                throw new InvalidDataException("Identity file length is invalid.");
            envelope = new byte[checked((int)stream.Length)];
            stream.ReadExactly(envelope);
        }
        if (!envelope.AsSpan(0, 4).SequenceEqual(Magic) ||
            BinaryPrimitives.ReadInt32LittleEndian(envelope.AsSpan(4)) != FormatVersion ||
            BinaryPrimitives.ReadInt32LittleEndian(envelope.AsSpan(8)) != envelope.Length - 12)
            throw new InvalidDataException("Identity envelope is invalid or unsupported.");

        byte[] plaintext = UserDataProtection.Unprotect(envelope.AsSpan(12).ToArray(), MaximumPlaintextBytes);
        try
        {
            LocalIdentity identity;
            try
            {
                identity = JsonSerializer.Deserialize<LocalIdentity>(plaintext, JsonOptions)
                    ?? throw new InvalidDataException("Identity document is empty.");
            }
            catch (JsonException exception)
            {
                throw new InvalidDataException("Identity document is invalid.", exception);
            }
            Validate(identity);
            return identity;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void Validate(LocalIdentity identity)
    {
        if (identity.Version != FormatVersion || identity.DeviceId is null ||
            identity.DeviceId.Length != 64 || identity.DeviceId.Any(c => !char.IsAsciiHexDigitUpper(c)) ||
            !Guid.TryParseExact(identity.Uuid, "D", out Guid uuid) || uuid == Guid.Empty ||
            identity.CreatedUtc == default || identity.CreatedUtc.Offset != TimeSpan.Zero)
            throw new InvalidDataException("Identity fields are invalid or unsupported.");
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("This identity store requires Windows CurrentUser DPAPI.");
    }
}

internal static class UserDataProtection
{
    private const uint UiForbidden = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Length;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob input, string description,
        IntPtr optionalEntropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description,
        IntPtr optionalEntropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    internal static byte[] Protect(byte[] plaintext) => Transform(plaintext, true, 8192);

    internal static byte[] Unprotect(byte[] ciphertext, int maximumPlaintextBytes) =>
        Transform(ciphertext, false, maximumPlaintextBytes);

    private static byte[] Transform(byte[] input, bool protect, int maximumOutputBytes)
    {
        var pinned = GCHandle.Alloc(input, GCHandleType.Pinned);
        var output = new DataBlob();
        try
        {
            var blob = new DataBlob { Length = input.Length, Data = pinned.AddrOfPinnedObject() };
            bool succeeded = protect
                ? CryptProtectData(ref blob, "HWCommShare independent identity", IntPtr.Zero,
                    IntPtr.Zero, IntPtr.Zero, UiForbidden, out output)
                : CryptUnprotectData(ref blob, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, IntPtr.Zero, UiForbidden, out output);
            if (!succeeded)
                throw new CryptographicException("Windows user data protection failed.",
                    new Win32Exception(Marshal.GetLastWin32Error()));
            if (output.Length <= 0 || output.Length > maximumOutputBytes || output.Data == IntPtr.Zero)
                throw new InvalidDataException("Protected identity output length is invalid.");
            byte[] result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, output.Length);
            return result;
        }
        finally
        {
            if (output.Data != IntPtr.Zero)
            {
                // Unprotected output contains plaintext identity data.
                if (!protect && output.Length > 0 && output.Length <= maximumOutputBytes)
                    Marshal.Copy(new byte[output.Length], 0, output.Data, output.Length);
                LocalFree(output.Data);
            }
            pinned.Free();
        }
    }
}

public static class IndependentIdentitySelfTest
{
    public static void Run()
    {
        string directory = Path.Combine(Path.GetTempPath(), "hwcommshare-identity-test-" + Guid.NewGuid().ToString("N"));
        var store = new IndependentIdentityStore(directory);
        try
        {
            var identities = new LocalIdentity[16];
            Parallel.For(0, identities.Length, i => identities[i] = store.GetOrCreateIdentity());
            if (identities.Any(identity => identity != identities[0]) || store.ReadIdentity() != identities[0])
                throw new InvalidOperationException("Concurrent identity creation diverged.");
            byte[] original = File.ReadAllBytes(store.IdentityPath);
            if (System.Text.Encoding.UTF8.GetString(original).Contains(identities[0].DeviceId, StringComparison.Ordinal))
                throw new InvalidOperationException("Identity was stored as plaintext.");

            byte[] damaged = (byte[])original.Clone();
            damaged[^1] ^= 1;
            File.WriteAllBytes(store.IdentityPath, damaged);
            ExpectFailure(store);
            if (!File.ReadAllBytes(store.IdentityPath).SequenceEqual(damaged))
                throw new InvalidOperationException("Damaged identity was silently replaced.");
            File.WriteAllBytes(store.IdentityPath, original.AsSpan(0, 8).ToArray());
            ExpectFailure(store);
            File.WriteAllBytes(store.IdentityPath, new byte[8193]);
            ExpectFailure(store);
            File.WriteAllBytes(store.IdentityPath, original);
            if (store.GetOrCreateIdentity() != identities[0])
                throw new InvalidOperationException("Identity did not persist across store instances.");
        }
        finally
        {
            // This directory was uniquely allocated by this test, and only exact files are removed.
            if (File.Exists(store.IdentityPath)) File.Delete(store.IdentityPath);
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: false);
        }
    }

    private static void ExpectFailure(IndependentIdentityStore store)
    {
        try
        {
            store.GetOrCreateIdentity();
        }
        catch (Exception exception) when (exception is InvalidDataException or CryptographicException)
        {
            return;
        }
        throw new InvalidOperationException("Invalid identity was accepted.");
    }
}
