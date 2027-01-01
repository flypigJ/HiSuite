using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Math;

namespace HwCommShare.Independent.Protocol;

// Independent port of OpenHarmony deviceauth legacy PAKE v1 DL-SPEKE / EC-SPEKE.
// Source reference/Apache-2.0 attribution: security_device_auth commit
// bcbec44ad9774a573146316a074ed8132b12f878, services/protocol/src/pake_protocol.
// Only the selected implemented algorithm bit (DL_PAKE_V1=1 or EC_PAKE_V1=2) is advertised.
public sealed partial class HiChainPakeV1Client : IDisposable
{
    public const string GroupSession = "com.huawei.devicegroupmanage";
    public const string DeviceManagerGroupOwner = "ohos.distributedhardware.devicemanager";
    private byte[] pin;
    private byte[] sessionKey = [];
    private byte[] hmacKey = [];
    private byte[] clientChallenge = [];
    private byte[] serverChallenge = [];
    private byte[] salt = [];
    private readonly string ownId, groupId, groupName, appId, requestId;
    private readonly bool useEc;
    private string Version => useEc ? "2.0.2" : "2.0.1";
    private int state;
    public bool PakeVerified => state >= 3 && state < 99;
    public bool BindingVerified { get; private set; }

    public HiChainPakeV1Client(ReadOnlySpan<byte> pinAscii, string ownDeviceId, string groupId,
        string groupName, long requestId, string appId = DeviceManagerGroupOwner, bool useEc = false)
    {
        if (pinAscii.Length < 4 || pinAscii.Length > 128) throw new ArgumentException("Invalid PIN length.");
        ArgumentException.ThrowIfNullOrWhiteSpace(ownDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(groupId);
        ArgumentException.ThrowIfNullOrWhiteSpace(groupName);
        this.pin = pinAscii.ToArray();
        ownId = ownDeviceId; this.groupId = groupId; this.groupName = groupName; this.appId = appId;
        this.requestId = requestId.ToString(CultureInfo.InvariantCulture);
        this.useEc = useEc;
    }

    public byte[] CreateJoinRequest()
    {
        RequireState(0);
        state = 1;
        return Wrap(1, new() { ["support256mod"] = false, ["operationCode"] = 1 });
    }

    public byte[] ProcessServerResponse(JsonElement message)
    {
        RequireState(1);
        try
        {
            var payload = ValidateMessage(message, 0x8001);
            salt = Hex(payload, "salt", 16);
            serverChallenge = Hex(payload, "challenge", 16);
            var peerPublic = Hex(payload, "epk");
            if (useEc) return ProcessEcResponse(peerPublic);
            if (peerPublic.Length != 384)
                throw new InvalidDataException("Only the advertised 3072-bit DL-SPEKE group is accepted.");
            var prime = new BigInteger(Prime3072, 16);
            var peer = new BigInteger(1, peerPublic);
            ValidatePublic(peer, prime);
            // OpenHarmony's loader maps these operations to HKDF-SHA256 and bigNumExpMod.
            var secret = HKDF.DeriveKey(HashAlgorithmName.SHA256, pin, 32, salt, Encoding.ASCII.GetBytes("hichain_speke_base_info"));
            CryptographicOperations.ZeroMemory(pin); pin = [];
            var privateBytes = RandomNumberGenerator.GetBytes(32);
            try
            {
                var exponent = new BigInteger(1, privateBytes);
                if (exponent.SignValue == 0) throw new CryptographicException("Invalid zero private exponent.");
                var generator = new BigInteger(1, secret).ModPow(BigInteger.Two, prime);
                ValidatePublic(generator, prime);
                var publicKey = FixedWidth(generator.ModPow(exponent, prime), 384);
                var shared = FixedWidth(peer.ModPow(exponent, prime), 384);
                try
                {
                    var union = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 48, salt,
                        Encoding.ASCII.GetBytes("hichain_speke_sessionkey_info"));
                    sessionKey = union[..16]; hmacKey = union[16..];
                    CryptographicOperations.ZeroMemory(union);
                }
                finally { CryptographicOperations.ZeroMemory(shared); }
                clientChallenge = RandomNumberGenerator.GetBytes(16);
                var proof = HMACSHA256.HashData(hmacKey, Concat(clientChallenge, serverChallenge));
                state = 2;
                return Wrap(2, new()
                {
                    ["epk"] = Convert.ToHexString(publicKey), ["kcfData"] = Convert.ToHexString(proof),
                    ["challenge"] = Convert.ToHexString(clientChallenge)
                });
            }
            finally { CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(privateBytes); }
        }
        catch { Dispose(); throw; }
    }

    public void VerifyServerConfirm(JsonElement message)
    {
        RequireState(2);
        try
        {
            var payload = ValidateMessage(message, 0x8002);
            var proof = Hex(payload, "kcfData", 32);
            var expected = HMACSHA256.HashData(hmacKey, Concat(serverChallenge, clientChallenge));
            var matches = CryptographicOperations.FixedTimeEquals(proof, expected);
            CryptographicOperations.ZeroMemory(expected);
            if (!matches) throw new CryptographicException("Phone PAKE confirmation failed.");
            state = 3;
        }
        catch { Dispose(); throw; }
    }

    private byte[] Wrap(int message, Dictionary<string, object> payload)
    {
        payload["version"] = new { minVersion = "1.0.0", currentVersion = Version };
        var root = new Dictionary<string, object>
        {
            ["message"] = message, ["payload"] = payload,
            ["groupId"] = groupId, ["groupName"] = groupName, ["groupOp"] = 3,
            ["groupType"] = 256, ["peerDeviceId"] = ownId, ["connDeviceId"] = ownId,
            ["appId"] = appId, ["requestId"] = requestId, ["ownerName"] = ""
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(root);
        var terminated = new byte[json.Length + 1]; json.CopyTo(terminated, 0);
        return terminated;
    }

    private JsonElement ValidateMessage(JsonElement root, int expectedMessage)
    {
        if (root.TryGetProperty("groupErrorMsg", out var error))
            throw new InvalidDataException($"Phone group operation failed: {error.GetRawText()}.");
        if (root.GetProperty("message").GetInt32() != expectedMessage)
            throw new InvalidDataException("Unexpected HiChain protocol state/message.");
        if (root.TryGetProperty("requestId", out var request) && request.GetString() != requestId)
            throw new InvalidDataException("HiChain request ID mismatch.");
        if (root.TryGetProperty("groupId", out var group) && group.GetString() != groupId)
            throw new InvalidDataException("HiChain group ID mismatch.");
        var payload = root.GetProperty("payload");
        if (payload.TryGetProperty("errorCode", out var errorCode))
            throw new InvalidDataException($"Phone PAKE error: {errorCode.GetRawText()}.");
        var version = payload.GetProperty("version");
        if (version.GetProperty("currentVersion").GetString() != Version)
            throw new InvalidDataException("Peer selected an unsupported PAKE algorithm/version.");
        return payload;
    }

    private static byte[] Hex(JsonElement element, string name, int expectedLength = -1)
    {
        var text = element.GetProperty(name).GetString() ?? throw new InvalidDataException("Missing hex field.");
        if (text.Length > 16384 || (text.Length & 1) != 0) throw new InvalidDataException("Invalid hex length.");
        var result = Convert.FromHexString(text);
        if (expectedLength >= 0 && result.Length != expectedLength) throw new InvalidDataException("Unexpected field length.");
        return result;
    }

    private byte[] ProcessEcResponse(byte[] peerPublic)
    {
        if (peerPublic.Length != 32) throw new InvalidDataException("Only advertised X25519 EC-SPEKE is accepted.");
        var secret = HKDF.DeriveKey(HashAlgorithmName.SHA256, pin, 32, salt, Encoding.ASCII.GetBytes("hichain_speke_base_info"));
        CryptographicOperations.ZeroMemory(pin); pin = [];
        var ephemeral = HiChainEcMath.NewEphemeralPrivate();
        byte[] shared = [];
        try
        {
            var basePoint = HiChainEcMath.HashToPoint(secret);
            var publicKey = HiChainEcMath.Agree(ephemeral, basePoint);
            shared = HiChainEcMath.Agree(ephemeral, peerPublic);
            var union = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 48, salt,
                Encoding.ASCII.GetBytes("hichain_speke_sessionkey_info"));
            sessionKey = union[..16]; hmacKey = union[16..];
            CryptographicOperations.ZeroMemory(union);
            clientChallenge = RandomNumberGenerator.GetBytes(16);
            var proof = HMACSHA256.HashData(hmacKey, Concat(clientChallenge, serverChallenge));
            state = 2;
            return Wrap(2, new()
            {
                ["epk"] = Convert.ToHexString(publicKey), ["kcfData"] = Convert.ToHexString(proof),
                ["challenge"] = Convert.ToHexString(clientChallenge)
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(ephemeral);
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    private static void ValidatePublic(BigInteger key, BigInteger prime)
    {
        if (key.CompareTo(BigInteger.One) <= 0 || key.CompareTo(prime.Subtract(BigInteger.One)) >= 0)
            throw new CryptographicException("Invalid DL-SPEKE public key.");
    }

    private static byte[] FixedWidth(BigInteger value, int length)
    {
        var bytes = value.ToByteArrayUnsigned();
        if (bytes.Length > length) throw new CryptographicException("Oversized DH value.");
        var result = new byte[length]; bytes.CopyTo(result, length - bytes.Length);
        CryptographicOperations.ZeroMemory(bytes); return result;
    }

    private static byte[] Concat(params byte[][] items)
    {
        var result = new byte[items.Sum(item => item.Length)]; var offset = 0;
        foreach (var item in items) { item.CopyTo(result, offset); offset += item.Length; }
        return result;
    }

    private void RequireState(int expected)
    {
        if (state != expected) throw new InvalidOperationException("Incorrect PAKE state.");
    }

    public void Dispose()
    {
        foreach (var secret in new[] { pin, sessionKey, hmacKey, salt, clientChallenge, serverChallenge })
            CryptographicOperations.ZeroMemory(secret);
        state = 99;
    }

    private const string Prime3072 =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
        "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33" +
        "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864" +
        "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2" +
        "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
}
