using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace HwCommShare.Independent.Protocol;

public sealed partial class HiChainPakeV1Client
{
    public sealed record VerifiedPeerBinding(byte[] PeerAuthId, byte[] PeerPublicKey, byte[] OwnPublicKey, int PeerUserType);
    private byte[] ownPublicKey = [];

    // Caller generates and securely persists a fresh independent seed. No key store is read here.
    public byte[] CreateBindExchangeRequest(ReadOnlySpan<byte> ownEd25519Seed)
    {
        RequireState(3);
        if (ownEd25519Seed.Length != 32) throw new ArgumentException("Ed25519 seed must contain 32 bytes.");
        try
        {
            var seedCopy = ownEd25519Seed.ToArray();
            Ed25519PrivateKeyParameters privateKey;
            try { privateKey = new Ed25519PrivateKeyParameters(seedCopy, 0); }
            finally { CryptographicOperations.ZeroMemory(seedCopy); }
            ownPublicKey = privateKey.GeneratePublicKey().GetEncoded();
            var authInfo = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
            {
                ["authId"] = Convert.ToHexString(Encoding.UTF8.GetBytes(ownId)),
                ["authPk"] = Convert.ToHexString(ownPublicKey)
            });
            // Official HUKS adapter hashes with SHA256 before plain Ed25519 (not Ed25519ph).
            var digest = SHA256.HashData(Concat(clientChallenge, serverChallenge, authInfo));
            var signer = new Ed25519Signer(); signer.Init(true, privateKey);
            signer.BlockUpdate(digest, 0, digest.Length);
            var signature = signer.GenerateSignature();
            var plaintext = Concat(authInfo, signature);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var encrypted = new byte[plaintext.Length]; var tag = new byte[16];
            try
            {
                using var aes = new AesGcm(sessionKey, 16);
                aes.Encrypt(nonce, plaintext, encrypted, tag, Encoding.ASCII.GetBytes("hichain_exchange_request"));
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); CryptographicOperations.ZeroMemory(digest); }
            state = 4;
            return Wrap(3, new()
            {
                ["exAuthInfo"] = Convert.ToHexString(Concat(nonce, encrypted, tag)), ["peerUserType"] = 0
            });
        }
        catch { Dispose(); throw; }
    }

    public VerifiedPeerBinding ProcessBindExchangeResponse(JsonElement message, string? expectedPeerAuthId = null)
    {
        RequireState(4);
        byte[] plaintext = [];
        try
        {
            var payload = ValidateMessage(message, 0x8003);
            var packed = Hex(payload, "exAuthInfo");
            if (packed.Length < 94) throw new InvalidDataException("Truncated binding exchange.");
            var ciphertextLength = packed.Length - 28;
            plaintext = new byte[ciphertextLength];
            using (var aes = new AesGcm(sessionKey, 16))
                aes.Decrypt(packed.AsSpan(0, 12), packed.AsSpan(12, ciphertextLength),
                    packed.AsSpan(packed.Length - 16, 16), plaintext,
                    Encoding.ASCII.GetBytes("hichain_exchange_response"));
            var authInfoLength = plaintext.Length - 64;
            using var authInfo = JsonDocument.Parse(plaintext.AsMemory(0, authInfoLength));
            var peerAuthId = Hex(authInfo.RootElement, "authId");
            var peerPublicKey = Hex(authInfo.RootElement, "authPk", 32);
            if (peerAuthId.Length == 0 || peerAuthId.Length > 512 ||
                CryptographicOperations.FixedTimeEquals(peerAuthId, Encoding.UTF8.GetBytes(ownId)))
                throw new CryptographicException("Invalid peer authentication identity.");
            if (expectedPeerAuthId != null &&
                !CryptographicOperations.FixedTimeEquals(peerAuthId, Encoding.UTF8.GetBytes(expectedPeerAuthId)))
                throw new CryptographicException("Peer binding identity mismatch.");
            var transcript = Concat(serverChallenge, clientChallenge, plaintext[..authInfoLength]);
            var digest = SHA256.HashData(transcript);
            var verifier = new Ed25519Signer(); verifier.Init(false, new Ed25519PublicKeyParameters(peerPublicKey, 0));
            verifier.BlockUpdate(digest, 0, digest.Length);
            var verified = verifier.VerifySignature(plaintext[authInfoLength..]);
            CryptographicOperations.ZeroMemory(digest); CryptographicOperations.ZeroMemory(transcript);
            if (!verified) throw new CryptographicException("Phone identity signature verification failed.");
            var peerUserType = payload.TryGetProperty("peerUserType", out var type) ? type.GetInt32() : 0;
            if (peerUserType is not (0 or 1)) throw new InvalidDataException("Unsupported peer identity type.");
            state = 5; BindingVerified = true;
            return new VerifiedPeerBinding(peerAuthId, peerPublicKey, ownPublicKey.ToArray(), peerUserType);
        }
        catch { Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
}
