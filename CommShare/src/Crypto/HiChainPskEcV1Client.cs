using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace HwCommShare.Independent.Protocol;

// OpenHarmony deviceauth standard account-unrelated PSK + EC-PAKE-v1.
// Reauthenticates ONLY an identity created and normally bound by this client.
// Source: deviceauth bcbec44ad9774a573146316a074ed8132b12f878;
// Ed25519 conversion: HUKS 334b31453086b90ebe8ab70cc8d9e90cd6694149.
public sealed class HiChainPskEcV1Client : IDisposable
{
    public const string ProtocolVersion = "2.0.10"; // EC_PAKE_V1 (2) | PSK_SPEKE (8)
    private readonly string groupId;
    private readonly byte[] ownAuthId, peerAuthId;
    private readonly int keyLength, peerUserType;
    private byte[] longTermPsk;
    private byte[] sessionKey = [], hmacKey = [], salt = [], clientChallenge = [], serverChallenge = [];
    private int state;
    public bool Authenticated => state == 3;

    public HiChainPskEcV1Client(ReadOnlySpan<byte> ownEd25519Seed, ReadOnlySpan<byte> peerEd25519PublicKey,
        ReadOnlySpan<byte> ownAuthId, ReadOnlySpan<byte> peerAuthId, string groupId,
        int keyLength = 16, int peerUserType = 0)
    {
        if (keyLength != 16 && keyLength != 32) throw new ArgumentException("Only 16/32-byte SoftBus keys are supported.");
        if (ownAuthId.Length is < 1 or > 256 || peerAuthId.Length is < 1 or > 256 || ownAuthId.SequenceEqual(peerAuthId))
            throw new ArgumentException("Invalid or duplicate paired authentication identities.");
        if (peerUserType != 0) throw new ArgumentException("Only standard paired-device user type zero is implemented.");
        ArgumentException.ThrowIfNullOrWhiteSpace(groupId);
        this.ownAuthId = ownAuthId.ToArray(); this.peerAuthId = peerAuthId.ToArray();
        this.groupId = groupId; this.keyLength = keyLength; this.peerUserType = peerUserType;
        longTermPsk = DerivePairedPsk(ownEd25519Seed, peerEd25519PublicKey);
    }

    public byte[] CreateAuthRequest()
    {
        RequireState(0); state = 1;
        return Wrap(0x11, new()
        {
            ["support256mod"] = false, ["operationCode"] = 2,
            ["pkgName"] = HiChainPakeV1Client.GroupSession, ["serviceType"] = groupId,
            ["peerUserType"] = 0, ["peerAuthId"] = Convert.ToHexString(ownAuthId), ["keyLength"] = keyLength
        }, first: true);
    }

    public byte[] ProcessServerResponse(JsonElement message)
    {
        RequireState(1);
        byte[] nonce = [], derivedPsk = [], pskAscii = [], secret = [], ephemeral = [], shared = [];
        try
        {
            var payload = Validate(message, 0x8011);
            if (!CryptographicOperations.FixedTimeEquals(Hex(payload, "peerAuthId"), peerAuthId) ||
                payload.GetProperty("peerUserType").GetInt32() != peerUserType)
                throw new CryptographicException("Peer identity differs from the independently paired identity.");
            salt = Hex(payload, "salt", 16); nonce = Hex(payload, "nonce", 32);
            serverChallenge = Hex(payload, "challenge", 16);
            var peerPublic = Hex(payload, "epk", 32);
            derivedPsk = Kdf(longTermPsk, nonce, "hichain_tmp_auth_enc_key", 32);
            CryptographicOperations.ZeroMemory(longTermPsk); longTermPsk = [];
            // ConvertPakeV1Psk uses lower-case ASCII hex with no terminating NUL.
            pskAscii = new byte[64];
            ReadOnlySpan<byte> digits = "0123456789abcdef"u8;
            for (int i = 0; i < 32; i++) { pskAscii[2*i] = digits[derivedPsk[i] >> 4]; pskAscii[2*i+1] = digits[derivedPsk[i] & 15]; }
            secret = Kdf(pskAscii, salt, "hichain_speke_base_info", 32);
            ephemeral = HiChainEcMath.NewEphemeralPrivate();
            var publicKey = HiChainEcMath.Agree(ephemeral, HiChainEcMath.HashToPoint(secret));
            shared = HiChainEcMath.Agree(ephemeral, peerPublic);
            var union = Kdf(shared, salt, "hichain_speke_sessionkey_info", 48);
            sessionKey = union[..16]; hmacKey = union[16..]; CryptographicOperations.ZeroMemory(union);
            clientChallenge = RandomNumberGenerator.GetBytes(16);
            var proof = HMACSHA256.HashData(hmacKey, clientChallenge.Concat(serverChallenge).ToArray());
            state = 2;
            return Wrap(0x12, new() { ["epk"] = Convert.ToHexString(publicKey),
                ["kcfData"] = Convert.ToHexString(proof), ["challenge"] = Convert.ToHexString(clientChallenge) });
        }
        catch { Dispose(); throw; }
        finally { foreach (var value in new[] { nonce, derivedPsk, pskAscii, secret, ephemeral, shared }) CryptographicOperations.ZeroMemory(value); }
    }

    // Returns a fresh owned buffer only AFTER peer proof verification. Caller must erase it.
    public byte[] VerifyServerConfirm(JsonElement message)
    {
        RequireState(2);
        try
        {
            var payload = Validate(message, 0x8012);
            var expected = HMACSHA256.HashData(hmacKey, serverChallenge.Concat(clientChallenge).ToArray());
            var valid = CryptographicOperations.FixedTimeEquals(expected, Hex(payload, "kcfData", 32));
            CryptographicOperations.ZeroMemory(expected);
            if (!valid) throw new CryptographicException("Paired peer authentication proof failed.");
            var key = Kdf(sessionKey, salt, "hichain_return_key", keyLength);
            Erase(); state = 3;
            return key;
        }
        catch { Dispose(); throw; }
    }

    public static byte[] DerivePairedPsk(ReadOnlySpan<byte> ownSeed, ReadOnlySpan<byte> peerPublicKey)
    {
        if (ownSeed.Length != 32 || peerPublicKey.Length != 32) throw new ArgumentException("Ed25519 seed/public key must be 32 bytes.");
        var peer = peerPublicKey.ToArray();
        if (!Ed25519.ValidatePublicKeyFull(peer, 0)) throw new CryptographicException("Invalid Ed25519 paired peer public key.");
        var privateHash = SHA512.HashData(ownSeed);
        var privateKey = privateHash[..32];
        try
        {
            privateKey[0] &= 248; privateKey[31] &= 127; privateKey[31] |= 64;
            peer[31] &= 127; Array.Reverse(peer);
            var y = new BigInteger(1, peer);
            var p = BigInteger.One.ShiftLeft(255).Subtract(BigInteger.ValueOf(19));
            var u = BigInteger.One.Add(y).Multiply(BigInteger.One.Subtract(y).Mod(p).ModInverse(p)).Mod(p);
            var encoded = u.ToByteArrayUnsigned(); var xPublic = new byte[32];
            encoded.CopyTo(xPublic, 32 - encoded.Length); Array.Reverse(xPublic);
            return HiChainEcMath.Agree(privateKey, xPublic);
        }
        finally { CryptographicOperations.ZeroMemory(privateHash); CryptographicOperations.ZeroMemory(privateKey); }
    }

    private static JsonElement Validate(JsonElement root, int expectedMessage)
    {
        if (root.GetProperty("message").GetInt32() != expectedMessage || root.GetProperty("authForm").GetInt32() != 0)
            throw new InvalidDataException("Unexpected reauthentication message or authentication form.");
        var payload = root.GetProperty("payload");
        if (payload.TryGetProperty("errorCode", out _)) throw new InvalidDataException("Peer rejected reauthentication.");
        if (payload.GetProperty("version").GetProperty("currentVersion").GetString() != ProtocolVersion)
            throw new InvalidDataException("Unsupported PSK EC-PAKE algorithm/version.");
        return payload;
    }

    private static byte[] Wrap(int message, Dictionary<string, object> payload, bool first = false)
    {
        payload["version"] = new { minVersion = "1.0.0", currentVersion = ProtocolVersion };
        var json = JsonSerializer.SerializeToUtf8Bytes(new { message, authForm = 0, isDeviceLevel = first, payload });
        var terminated = new byte[json.Length + 1]; json.CopyTo(terminated, 0); return terminated;
    }

    private static byte[] Hex(JsonElement payload, string key, int expectedLength = -1)
    {
        var text = payload.GetProperty(key).GetString() ?? throw new InvalidDataException("Missing hex field.");
        if (text.Length > 1024 || text.Length % 2 != 0) throw new InvalidDataException("Invalid hex field length.");
        var bytes = Convert.FromHexString(text);
        if (expectedLength >= 0 && bytes.Length != expectedLength) throw new InvalidDataException("Unexpected field length.");
        return bytes;
    }
    private static byte[] Kdf(byte[] key, byte[] salt, string info, int length) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, length, salt, Encoding.ASCII.GetBytes(info));
    private void RequireState(int expected) { if (state != expected) throw new InvalidOperationException("Incorrect reauthentication state."); }
    private void Erase() { foreach (var value in new[] { longTermPsk, sessionKey, hmacKey, salt, clientChallenge, serverChallenge }) CryptographicOperations.ZeroMemory(value); }
    public void Dispose() { Erase(); state = 99; }
}
