using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>
/// Caches the last authenticated RFCOMM channel for a Bluetooth target (keyed by
/// SHA-256 of the MAC, never plaintext) so reconnects can skip the SDP round-trip
/// while falling back to SDP automatically if the phone reassigns channels.
/// </summary>
public static class RfcommChannelCache
{
    public const string FileName = "rfcomm-channel.json";

    public static string CachePath(string stateDirectory) =>
        Path.Combine(Path.GetFullPath(stateDirectory), FileName);

    public static uint TryRead(string stateDirectory, ulong address)
    {
        string path = CachePath(stateDirectory);
        if (!File.Exists(path)) return 0;
        try
        {
            var json = ProductStorage.ReadJson(path);
            if (json is not { ValueKind: JsonValueKind.Object } root) return 0;
            if (!root.TryGetProperty("addressSha256", out var hash) || hash.ValueKind != JsonValueKind.String ||
                !string.Equals(hash.GetString(), HashAddress(address), StringComparison.Ordinal))
                return 0;
            if (!root.TryGetProperty("channel", out var port) || port.ValueKind != JsonValueKind.Number ||
                !port.TryGetUInt32(out uint channel) || channel is < 1 or > 30)
                return 0;
            return channel;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return 0;
        }
    }

    public static void Write(string stateDirectory, ulong address, uint channel)
    {
        if (channel is < 1 or > 30) return;
        try
        {
            Directory.CreateDirectory(stateDirectory);
            ProductStorage.WriteJson(CachePath(stateDirectory), new
            {
                addressSha256 = HashAddress(address),
                channel,
                updatedUtc = DateTimeOffset.UtcNow
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static void Clear(string stateDirectory)
    {
        try
        {
            string path = CachePath(stateDirectory);
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static bool CanRetryWithSdp(IReadOnlyDictionary<string, object?> authenticationReport)
    {
        if (authenticationReport.GetValueOrDefault("authenticated") is true) return false;
        return authenticationReport.GetValueOrDefault("outcome") is
            "IdentityExchangePending" or "AuthenticationDeadline" or "PeerClosed" or
            "BrControlStoppedAuthentication" or "AuthenticationValidationFailed";
    }

    private static string HashAddress(ulong address)
    {
        string hex = address.ToString("X12", CultureInfo.InvariantCulture);
        return Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(hex)));
    }
}
