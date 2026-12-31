using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent;

public sealed record OwnBrNodeInfo(string NetworkId, byte[] Payload);
public sealed record PeerBrNodeInfoValidation(bool DeviceIdMatches, bool NetworkIdPresent,
    int AuthVersion, int UserId, string[] FieldNames);

internal sealed class UnsupportedDeviceAttestationException() : NotSupportedException("Peer device attestation cannot be verified.");

// OpenHarmony auth_session_json.c: IS_NEED_PACK_CERT is consumed by PackCertificateInfo
// for our outbound NodeInfo. UnpackCertificateInfo uses the receiver's own policy.
// A paired PC cannot attest. It sends its ordinary profile and needs the phone's
// CloseAck before proceeding. Never infer a verified certificate from a request.
internal sealed class PeerNodeInfoClaims
{
    internal int AuthVersion { get; }
    internal bool RequestsLocalCertificate { get; }
    internal string? AccountHash { get; }
    private readonly int? userId;
    private readonly string? udidHash;

    internal PeerNodeInfoClaims(JsonElement identity)
    {
        BrNodeInfoCodec.RejectUnsupportedAttestation(identity);
        AuthVersion = identity.TryGetProperty("authVersion", out var version) ? version.GetInt32() : 0;
        RequestsLocalCertificate = identity.TryGetProperty("IS_NEED_PACK_CERT", out var request) && request.GetBoolean();
        // Only the v2+ profiles bind the account and device hashes to the encrypted NodeInfo.
        if (AuthVersion is < 0 or > 3 || (RequestsLocalCertificate && AuthVersion < 2))
            throw new NotSupportedException("Unsupported peer identity profile.");
        userId = identity.TryGetProperty("USERID", out var user) ? user.GetInt32() : null;
        udidHash = identity.TryGetProperty("UDID_SHORT_HASH", out var udid) ? udid.GetString() : null;
        AccountHash = identity.TryGetProperty("accountHash", out var account) ? account.GetString() : null;
    }

    internal PeerBrNodeInfoValidation Validate(ReadOnlySpan<byte> plaintext, string pairedDeviceId) =>
        BrNodeInfoCodec.ValidatePeerNodeInfo(plaintext, pairedDeviceId, AuthVersion, userId,
            expectedUdidHash: udidHash, expectedAccountHash: AccountHash);
}

/// <summary>
/// Minimal ordinary BR NodeInfo sender and peer validation for authVersion 0 through 3. No IP, MAC, account,
/// attestation or vendor identity is synthesized. This is not a complete LNN ledger.
/// </summary>
public static class BrNodeInfoCodec
{
    // A prepared engine owns one local ledger. Reconnecting a socket does not
    // create another node. A new process gets a fresh, unrelated network ID.
    private static readonly byte[] LedgerNonce = RandomNumberGenerator.GetBytes(32);

    public static OwnBrNodeInfo CreateOwnNodeInfo(string ownDeviceId,
        string? deviceName = null, string? ownNetworkId = null,
        ulong? ownBluetoothAddress = null, LocalP2pServiceProfile? p2pServices = null,
        long? accountId = null)
    {
        ValidateString(ownDeviceId, 64, nameof(ownDeviceId));
        deviceName = WindowsDeviceInfo.ProtocolName(deviceName ?? WindowsDeviceInfo.AdvertisedName());
        ownNetworkId ??= Convert.ToHexString(HMACSHA256.HashData(LedgerNonce,
            Encoding.UTF8.GetBytes(ownDeviceId))).ToLowerInvariant();
        ValidateString(ownNetworkId, 64, nameof(ownNetworkId));
        if (ownBluetoothAddress is 0 or > 0xFFFFFFFFFFFFUL)
            throw new ArgumentOutOfRangeException(nameof(ownBluetoothAddress), "Expected a nonzero 48-bit local Bluetooth address.");
        // softbus_bus_center.h: BIT_BR = 1 and STATIC_CAP_BIT_BR = 1.
        // Only publish a usable BR lane when the owned socket supplied its real local address.
        int brCapability = ownBluetoothAddress.HasValue ? 1 << 1 : 0;
        var fields = new Dictionary<string, object>
        {
            ["CODE"] = 5,
            ["DEVICE_UDID"] = ownDeviceId,
            ["NETWORK_ID"] = ownNetworkId,
            ["DEVICE_NAME"] = deviceName,
            ["DEVICE_TYPE"] = "PC",
            ["authVersion"] = 0,
            ["TRANSPORT_PROTOCOL"] = 1, // LNN_PROTOCOL_BR; actual transport implemented here.
            ["CONN_CAP"] = brCapability,
            ["NEW_CONN_CAP"] = brCapability, // Preferred by parser; CONN_CAP is its legacy fallback.
            ["STATIC_NET_CAP"] = brCapability,
            ["AUTH_CAP"] = 0,
            ["HB_CAP"] = 0,
            ["FEATURE"] = 0,
            ["CONN_SUB_FEATURE"] = 0
        };
        if (accountId is > 0)
        {
            fields["ACCOUNT_ID"] = accountId.Value;
        }
        if (ownBluetoothAddress is ulong address)
        {
            // PackCommonEx uses uppercase, colon-separated BT_MAC. Integer ordering matches BTH_ADDR.
            string hex = address.ToString("X12", CultureInfo.InvariantCulture);
            fields["BT_MAC"] = string.Join(":", Enumerable.Range(0, 6).Select(index => hex.Substring(index * 2, 2)));
        }
        p2pServices?.Apply(fields);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(fields);
        byte[] payload = new byte[json.Length + 1];
        json.CopyTo(payload, 0);
        return new(ownNetworkId, payload);
    }

    internal static void RejectUnsupportedAttestation(JsonElement root)
    {
        if (root.TryGetProperty("ATTEST_CERTS", out _) || root.TryGetProperty("DEVICE_CERTS", out _) ||
            root.TryGetProperty("MANUFACTURE_CERTS", out _) || root.TryGetProperty("ROOT_CERTS", out _))
            throw new UnsupportedDeviceAttestationException();
    }

    /// <summary>Call only with plaintext whose GCM tag was verified for this session.
    /// requiresCertificates is a local requirement to verify peer attestation.</summary>
    public static PeerBrNodeInfoValidation ValidatePeerNodeInfo(ReadOnlySpan<byte> plaintext,
        string expectedDeviceId, int expectedAuthVersion = 0, int? expectedUserId = null,
        bool requiresCertificates = false, string? expectedUdidHash = null, string? expectedAccountHash = null)
    {
        ValidateString(expectedDeviceId, 64, nameof(expectedDeviceId));
        if (requiresCertificates || expectedAuthVersion is < 0 or > 3)
            throw new NotSupportedException("Certificate validation or this NodeInfo authentication version is unsupported.");
        if (plaintext.Length is <= 0 or > SoftBusSessionCipher.MaximumPlaintextLength)
            throw new InvalidDataException("Invalid NodeInfo plaintext length.");
        if (plaintext[^1] == 0) plaintext = plaintext[..^1];
        using var doc = JsonDocument.Parse(plaintext.ToArray(), new JsonDocumentOptions { MaxDepth = 32 });
        JsonElement root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("NodeInfo must be a JSON object.");
        RejectUnsupportedAttestation(root);
        var fields = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
            if (!fields.Add(property.Name)) throw new InvalidDataException("Duplicate NodeInfo field.");
        string deviceId = RequiredString(root, "DEVICE_UDID", 64);
        if (!string.Equals(deviceId, expectedDeviceId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("NodeInfo identity does not match the authenticated peer.");

        // UnpackBt does not require CODE; if supplied, reject the wrong message profile.
        if (root.TryGetProperty("CODE", out var code) && ReadInt(code, "CODE") != 5)
            throw new InvalidDataException("Expected BR NodeInfo code.");
        int authVersion = expectedAuthVersion;
        if (root.TryGetProperty("authVersion", out var version))
        {
            authVersion = ReadInt(version, "authVersion");
            if (authVersion != expectedAuthVersion)
                throw new InvalidDataException("NodeInfo changed the negotiated authentication version.");
        }
        int userId = root.TryGetProperty("USERID", out var user) ? ReadInt(user, "USERID") : 0;
        if (userId != 0 && (!expectedUserId.HasValue || userId != expectedUserId.Value))
            throw new InvalidDataException("NodeInfo user does not match the negotiated peer user.");
        if (expectedAuthVersion >= 2)
        {
            // IsInvalidExternalAuthInfo checks values committed in the identity exchange.
            // Require them even when the later NodeInfo omits authVersion; omission must not bypass validation.
            RequireLowerHexHash(expectedUdidHash, 16, "UDID_SHORT_HASH");
            RequireLowerHexHash(expectedAccountHash, 64, "accountHash");
            string actualUdidHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(deviceId)).AsSpan(0, 8))
                .ToLowerInvariant();
            if (!string.Equals(actualUdidHash, expectedUdidHash, StringComparison.Ordinal))
                throw new InvalidDataException("NodeInfo UDID hash does not match the identity exchange.");
            long accountId = 0; // ParseCommonJsonOptInfo defaults absent ACCOUNT_ID to 0.
            if (root.TryGetProperty("ACCOUNT_ID", out var account) &&
                (account.ValueKind != JsonValueKind.Number || !account.TryGetInt64(out accountId)))
                throw new InvalidDataException("NodeInfo ACCOUNT_ID must be a signed 64-bit integer.");
            string accountText = accountId.ToString(CultureInfo.InvariantCulture);
            string actualAccountHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(accountText)))
                .ToLowerInvariant();
            if (!string.Equals(actualAccountHash, expectedAccountHash, StringComparison.Ordinal))
                throw new InvalidDataException("NodeInfo account hash does not match the identity exchange.");
        }
        bool networkIdPresent = root.TryGetProperty("NETWORK_ID", out _);
        if (networkIdPresent) _ = RequiredString(root, "NETWORK_ID", 64);
        // Normal (non-meta) NodeInfo does not supply a UUID: retain the preceding identity UUID.
        return new(true, networkIdPresent, authVersion, userId, fields.ToArray());
    }

    /// <summary>Bounded post-decryption gzip expansion when compression was mutually negotiated.</summary>
    public static byte[] DecodePlaintext(ReadOnlySpan<byte> decrypted, bool compressed)
    {
        if (decrypted.Length is <= 0 or > SoftBusSessionCipher.MaximumPlaintextLength)
            throw new InvalidDataException("Invalid NodeInfo plaintext length.");
        if (!compressed) return decrypted.ToArray();
        using var input = new MemoryStream(decrypted.ToArray(), writable: false);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        byte[] buffer = new byte[4096];
        try
        {
            int count;
            while ((count = gzip.Read(buffer)) != 0)
            {
                if (output.Length + count > SoftBusSessionCipher.MaximumPlaintextLength)
                    throw new InvalidDataException("Expanded NodeInfo exceeds the diagnostic limit.");
                output.Write(buffer, 0, count);
            }
            return output.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static int ReadInt(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int number))
            throw new InvalidDataException($"Invalid NodeInfo {field} type.");
        return number;
    }

    private static void RequireLowerHexHash(string? value, int length, string field)
    {
        if (value is null || value.Length != length || value.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')))
            throw new InvalidDataException($"Missing or invalid identity-exchange {field}.");
    }

    private static string RequiredString(JsonElement root, string field, int maxBytes)
    {
        if (!root.TryGetProperty(field, out var value) || value.ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"Missing or invalid NodeInfo {field}.");
        string result = value.GetString()!;
        if (string.IsNullOrEmpty(result) || result.IndexOf('\0') >= 0 || Encoding.UTF8.GetByteCount(result) > maxBytes)
            throw new InvalidDataException($"Invalid NodeInfo {field} length.");
        return result;
    }

    private static void ValidateString(string value, int maxBytes, string name)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf('\0') >= 0 || Encoding.UTF8.GetByteCount(value) > maxBytes)
            throw new ArgumentException("Identity/name is empty, contains NUL or exceeds the source field limit.", name);
    }
}
