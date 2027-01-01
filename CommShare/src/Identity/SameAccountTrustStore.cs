using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>
/// DPAPI-protected 32-byte HMAC proofs linking the current Windows HMS account
/// to the paired phone's HiChain-authenticated SoftBus NodeInfo account hash.
/// Never stores raw account UIDs, account SHA-256 digests, or plaintext MACs.
/// </summary>
public static class SameAccountTrustStore
{
    public const string ExpectedFileName = "expected-account-proof.dpapi";
    public const string VerifiedPeerFileName = "peer-account-proof.dpapi";
    private static readonly byte[] Magic = "CSA1"u8.ToArray();
    private static readonly byte[] AnonymousDigest = SHA256.HashData("0"u8);

    public static string ExpectedPath(string stateDirectory) =>
        Path.Combine(Path.GetFullPath(stateDirectory), ExpectedFileName);

    public static string VerifiedPeerPath(string stateDirectory) =>
        Path.Combine(Path.GetFullPath(stateDirectory), VerifiedPeerFileName);

    public static byte[] BuildContext(string ownDeviceId, string peerDeviceId, string bluetoothAddress)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(bluetoothAddress);
        string compact = bluetoothAddress.Trim().Replace(":", "", StringComparison.Ordinal)
            .Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
        if (compact.Length != 12 || !compact.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Expected a 12-hex Bluetooth address.", nameof(bluetoothAddress));
        return Encoding.UTF8.GetBytes($"CommShare.AccountTrust.v1|{ownDeviceId}|{peerDeviceId.ToLowerInvariant()}|{compact}");
    }

    public static bool IsNonAnonymousAccountHashHex(string? hex64)
    {
        if (hex64 is not { Length: 64 }) return false;
        Span<byte> bytes = stackalloc byte[32];
        try
        {
            if (Convert.FromHexString(hex64, bytes, out _, out int written) != System.Buffers.OperationStatus.Done || written != 32)
                return false;
            bool anyNonZero = false;
            foreach (byte b in bytes) anyNonZero |= b != 0;
            return anyNonZero && !CryptographicOperations.FixedTimeEquals(bytes, AnonymousDigest);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static byte[] ComputeTagFromAccountHashHex(string peerAccountHashHex,
        string ownDeviceId, string peerDeviceId, string bluetoothAddress)
    {
        if (!IsNonAnonymousAccountHashHex(peerAccountHashHex))
            throw new InvalidDataException("Peer account hash is missing, invalid, or anonymous.");
        byte[] key = Convert.FromHexString(peerAccountHashHex);
        try { return HMACSHA256.HashData(key, BuildContext(ownDeviceId, peerDeviceId, bluetoothAddress)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static void WriteExpectedProof(string stateDirectory, ReadOnlySpan<byte> tag32) =>
        WriteTag(ExpectedPath(stateDirectory), tag32);

    public static byte[]? ReadExpectedProof(string stateDirectory) =>
        ReadTag(ExpectedPath(stateDirectory));

    public static void ClearExpectedProof(string stateDirectory) =>
        DeleteIfExists(ExpectedPath(stateDirectory));

    public static void WriteVerifiedPeerProof(string stateDirectory, ReadOnlySpan<byte> tag32) =>
        WriteTag(VerifiedPeerPath(stateDirectory), tag32);

    public static byte[]? ReadVerifiedPeerProof(string stateDirectory) =>
        ReadTag(VerifiedPeerPath(stateDirectory));

    public static void ClearVerifiedPeerProof(string stateDirectory) =>
        DeleteIfExists(VerifiedPeerPath(stateDirectory));

    public static bool Matches(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second) =>
        first.Length == 32 && second.Length == 32 && CryptographicOperations.FixedTimeEquals(first, second);

    private static void WriteTag(string path, ReadOnlySpan<byte> tag32)
    {
        if (tag32.Length != 32) throw new ArgumentException("Proof tag must be 32 bytes.", nameof(tag32));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        byte[] plain = new byte[Magic.Length + 32];
        try
        {
            Magic.CopyTo(plain, 0);
            tag32.CopyTo(plain.AsSpan(Magic.Length));
            byte[] cipher = UserDataProtection.Protect(plain);
            string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllBytes(temp, cipher);
                File.Move(temp, path, overwrite: true);
            }
            finally { DeleteIfExists(temp); }
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static byte[]? ReadTag(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            byte[] cipher = File.ReadAllBytes(path);
            if (cipher.Length is < 16 or > 4096) return null;
            byte[] plain = UserDataProtection.Unprotect(cipher, 128);
            try
            {
                if (plain.Length != Magic.Length + 32 || !plain.AsSpan(0, Magic.Length).SequenceEqual(Magic))
                    return null;
                return plain[Magic.Length..];
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
        {
            return null;
        }
    }

    private static void DeleteIfExists(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
