using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CleanShare.Nearby;

/// <summary>
/// Supported AES symmetric modes for Nearby control payload encryption.
/// </summary>
public enum NearbyCipherMode : byte
{
    AesCbc = 1,
    AesCfb = 2,
    AesCtr = 3,
}

/// <summary>
/// Manages HKDF-SHA256 derived 128-bit session keys/IVs, Encrypt-then-MAC (AES + HMAC-SHA256)
/// control frame protection, and atomic session key/IV rotation via TLV tags 0x1500/0x1501.
/// </summary>
public sealed class NearbySessionContext
{
    private const byte EnvelopeVersion = 1;
    private const int EnvelopeHeaderSize = 6;
    private const int MacByteSize = 32;
    public const int KeyByteSize = 16;
    public const int IvByteSize = 16;

    private static readonly byte[] MacKeyInfo = "CleanShare.Control.MacKey.v1"u8.ToArray();
    private static readonly byte[] AuthKeyInfo = "CleanShare.Control.AuthKey.v1"u8.ToArray();

    private readonly Lock _sync = new();
    private byte[] _sessionKey;
    private byte[] _sessionIv;

    public NearbyCipherMode DefaultCipherMode { get; }
    public int KeyRotationGeneration { get; private set; }

    public NearbySessionContext(
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> sessionIv,
        NearbyCipherMode defaultCipherMode = NearbyCipherMode.AesCbc)
    {
        if (sessionKey.Length != KeyByteSize)
        {
            throw new ArgumentException($"SessionKey must be {KeyByteSize} bytes.", nameof(sessionKey));
        }

        if (sessionIv.Length != IvByteSize)
        {
            throw new ArgumentException($"SessionIv must be {IvByteSize} bytes.", nameof(sessionIv));
        }

        if (defaultCipherMode is not (NearbyCipherMode.AesCbc or NearbyCipherMode.AesCfb or NearbyCipherMode.AesCtr))
        {
            throw new ArgumentOutOfRangeException(nameof(defaultCipherMode));
        }

        _sessionKey = sessionKey.ToArray();
        _sessionIv = sessionIv.ToArray();
        DefaultCipherMode = defaultCipherMode;
    }

    /// <summary>
    /// Derives a 16-byte SessionKey and 16-byte SessionIv using standard RFC 5869 HKDF-SHA256.
    /// </summary>
    public static NearbySessionContext DeriveFromSharedSecret(
        ReadOnlySpan<byte> inputKeyingMaterial,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        NearbyCipherMode defaultCipherMode = NearbyCipherMode.AesCbc)
    {
        if (inputKeyingMaterial.IsEmpty)
        {
            throw new ArgumentException("Input keying material must not be empty.", nameof(inputKeyingMaterial));
        }

        byte[] derived = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            inputKeyingMaterial.ToArray(),
            32,
            salt.ToArray(),
            info.ToArray());
        try
        {
            return new NearbySessionContext(
                derived.AsSpan(0, KeyByteSize),
                derived.AsSpan(KeyByteSize, IvByteSize),
                defaultCipherMode);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    public (byte[] SessionKey, byte[] SessionIv) ExportCurrentMaterial()
    {
        lock (_sync)
        {
            return (_sessionKey.ToArray(), _sessionIv.ToArray());
        }
    }

    /// <summary>
    /// Atomically updates both the 16-byte SessionKey and 16-byte SessionIv.
    /// </summary>
    public void RotateSessionKeyAndIv(ReadOnlySpan<byte> newSessionKey, ReadOnlySpan<byte> newSessionIv)
    {
        if (newSessionKey.Length != KeyByteSize)
        {
            throw new ArgumentException($"Rotated SessionKey must be {KeyByteSize} bytes.", nameof(newSessionKey));
        }

        if (newSessionIv.Length != IvByteSize)
        {
            throw new ArgumentException($"Rotated SessionIv must be {IvByteSize} bytes.", nameof(newSessionIv));
        }

        byte[] nextKey = newSessionKey.ToArray();
        byte[] nextIv = newSessionIv.ToArray();

        lock (_sync)
        {
            CryptographicOperations.ZeroMemory(_sessionKey);
            CryptographicOperations.ZeroMemory(_sessionIv);
            _sessionKey = nextKey;
            _sessionIv = nextIv;
            KeyRotationGeneration++;
        }
    }

    /// <summary>
    /// Builds a TLV sequence carrying 0x1500 (SessionKey) and 0x1501 (SessionIv) for peer key rotation.
    /// </summary>
    public static IReadOnlyList<TlvNode> CreateKeyRotationTlvs(ReadOnlySpan<byte> newSessionKey, ReadOnlySpan<byte> newSessionIv)
    {
        if (newSessionKey.Length != KeyByteSize)
        {
            throw new ArgumentException($"SessionKey must be {KeyByteSize} bytes.", nameof(newSessionKey));
        }

        if (newSessionIv.Length != IvByteSize)
        {
            throw new ArgumentException($"SessionIv must be {IvByteSize} bytes.", nameof(newSessionIv));
        }

        return
        [
            TlvNode.FromBytes(NearbyTlvTag.SessionKey, newSessionKey),
            TlvNode.FromBytes(NearbyTlvTag.SessionIv, newSessionIv),
        ];
    }

    /// <summary>
    /// Computes an HMAC-SHA256 authentication digest (for TLV tag 0x1101) over an 8-byte challenge nonce (0x1100).
    /// </summary>
    public byte[] ComputeAuthDigest(ReadOnlySpan<byte> authNonce)
    {
        (byte[] key, byte[] iv) = ExportCurrentMaterial();
        byte[] authKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, iv, AuthKeyInfo);
        try
        {
            return HMACSHA256.HashData(authKey, authNonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(iv);
            CryptographicOperations.ZeroMemory(authKey);
        }
    }

    public bool VerifyAuthDigest(ReadOnlySpan<byte> authNonce, ReadOnlySpan<byte> candidateDigest)
    {
        byte[] expected = ComputeAuthDigest(authNonce);
        return CryptographicOperations.FixedTimeEquals(expected, candidateDigest);
    }

    /// <summary>
    /// Encrypts and authenticates raw control payload bytes using AES (CBC/CFB/CTR) and Encrypt-then-MAC HMAC-SHA256.
    /// </summary>
    public byte[] ProtectControlPayload(ReadOnlySpan<byte> plaintext, NearbyCipherMode? modeOverride = null)
    {
        NearbyCipherMode mode = modeOverride ?? DefaultCipherMode;
        (byte[] key, byte[] iv) = ExportCurrentMaterial();
        try
        {
            byte[] ciphertext = EncryptAes(mode, key, iv, plaintext);
            byte[] packet = new byte[EnvelopeHeaderSize + ciphertext.Length + MacByteSize];
            packet[0] = EnvelopeVersion;
            packet[1] = (byte)mode;
            BinaryPrimitives.WriteInt32BigEndian(packet.AsSpan(2, 4), ciphertext.Length);
            ciphertext.CopyTo(packet.AsSpan(EnvelopeHeaderSize));

            byte[] macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, iv, MacKeyInfo);
            try
            {
                ReadOnlySpan<byte> authenticatedRegion = packet.AsSpan(0, EnvelopeHeaderSize + ciphertext.Length);
                HMACSHA256.HashData(macKey, authenticatedRegion, packet.AsSpan(EnvelopeHeaderSize + ciphertext.Length, MacByteSize));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(macKey);
            }

            return packet;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(iv);
        }
    }

    /// <summary>
    /// Verifies constant-time HMAC-SHA256 integrity and decrypts a protected control packet.
    /// </summary>
    public byte[] UnprotectControlPayload(ReadOnlySpan<byte> protectedPacket)
    {
        if (protectedPacket.Length < EnvelopeHeaderSize + MacByteSize)
        {
            throw new CryptographicException("Protected control packet is shorter than minimum envelope size.");
        }

        if (protectedPacket[0] != EnvelopeVersion)
        {
            throw new CryptographicException($"Unsupported control envelope version {protectedPacket[0]}.");
        }

        byte rawMode = protectedPacket[1];
        if (rawMode is < 1 or > 3)
        {
            throw new CryptographicException($"Unsupported control cipher mode {rawMode}.");
        }

        NearbyCipherMode mode = (NearbyCipherMode)rawMode;
        int ciphertextLen = BinaryPrimitives.ReadInt32BigEndian(protectedPacket.Slice(2, 4));
        if (ciphertextLen < 0 || protectedPacket.Length != EnvelopeHeaderSize + ciphertextLen + MacByteSize)
        {
            throw new CryptographicException("Protected control packet length does not match envelope header.");
        }

        (byte[] key, byte[] iv) = ExportCurrentMaterial();
        try
        {
            byte[] macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, iv, MacKeyInfo);
            try
            {
                ReadOnlySpan<byte> authenticatedRegion = protectedPacket[..(EnvelopeHeaderSize + ciphertextLen)];
                ReadOnlySpan<byte> receivedMac = protectedPacket.Slice(EnvelopeHeaderSize + ciphertextLen, MacByteSize);
                Span<byte> computedMac = stackalloc byte[MacByteSize];
                HMACSHA256.HashData(macKey, authenticatedRegion, computedMac);

                if (!CryptographicOperations.FixedTimeEquals(computedMac, receivedMac))
                {
                    throw new CryptographicException("Control payload HMAC-SHA256 verification failed.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(macKey);
            }

            ReadOnlySpan<byte> ciphertext = protectedPacket.Slice(EnvelopeHeaderSize, ciphertextLen);
            return DecryptAes(mode, key, iv, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(iv);
        }
    }

    /// <summary>
    /// Encodes a TLV sequence and encrypts/authenticates it as a protected control packet.
    /// </summary>
    public byte[] ProtectTlvNodes(IEnumerable<TlvNode> nodes, NearbyCipherMode? modeOverride = null)
    {
        byte[] encoded = TlvCodec.EncodeSequence(nodes);
        return ProtectControlPayload(encoded, modeOverride);
    }

    /// <summary>
    /// Verifies and decrypts a protected TLV control packet, atomically applying 0x1500/0x1501
    /// SessionKey + SessionIv rotation if present in the decoded TLV tree.
    /// </summary>
    public IReadOnlyList<TlvNode> UnprotectTlvNodes(ReadOnlySpan<byte> protectedPacket, bool autoRotateSessionMaterial = true)
    {
        byte[] decrypted = UnprotectControlPayload(protectedPacket);
        IReadOnlyList<TlvNode> nodes = TlvCodec.DecodeSequence(decrypted, validateStandardTags: true);

        if (autoRotateSessionMaterial)
        {
            TryApplyKeyRotationFromTlvs(nodes);
        }

        return nodes;
    }

    /// <summary>
    /// Inspects <paramref name="nodes"/> recursively for 0x1500 (SessionKey) and 0x1501 (SessionIv).
    /// If present, validates both are 16 bytes and updates the session context atomically.
    /// </summary>
    public bool TryApplyKeyRotationFromTlvs(IEnumerable<TlvNode> nodes)
    {
        TlvNode? keyNode = TlvCodec.FindTagRecursive(nodes, NearbyTlvTag.SessionKey);
        TlvNode? ivNode = TlvCodec.FindTagRecursive(nodes, NearbyTlvTag.SessionIv);

        if (keyNode is null && ivNode is null)
        {
            return false;
        }

        if (keyNode is null || ivNode is null)
        {
            throw new InvalidDataException("Incomplete session key rotation TLV: both 0x1500 (SessionKey) and 0x1501 (SessionIv) are required.");
        }

        byte[] newKey = keyNode.AsBytes();
        byte[] newIv = ivNode.AsBytes();
        RotateSessionKeyAndIv(newKey, newIv);
        return true;
    }

    private static byte[] EncryptAes(NearbyCipherMode mode, byte[] key, byte[] iv, ReadOnlySpan<byte> plaintext)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;

        return mode switch
        {
            NearbyCipherMode.AesCbc => aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7),
            NearbyCipherMode.AesCfb => aes.EncryptCfb(plaintext, iv, PaddingMode.None, feedbackSizeInBits: 8),
            NearbyCipherMode.AesCtr => TransformAesCtr(aes, iv, plaintext),
            _ => throw new CryptographicException($"Unsupported AES mode {mode}."),
        };
    }

    private static byte[] DecryptAes(NearbyCipherMode mode, byte[] key, byte[] iv, ReadOnlySpan<byte> ciphertext)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;

        return mode switch
        {
            NearbyCipherMode.AesCbc => aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7),
            NearbyCipherMode.AesCfb => aes.DecryptCfb(ciphertext, iv, PaddingMode.None, feedbackSizeInBits: 8),
            NearbyCipherMode.AesCtr => TransformAesCtr(aes, iv, ciphertext),
            _ => throw new CryptographicException($"Unsupported AES mode {mode}."),
        };
    }

    private static byte[] TransformAesCtr(Aes aes, ReadOnlySpan<byte> initialCounter, ReadOnlySpan<byte> input)
    {
        byte[] output = new byte[input.Length];
        Span<byte> counterBlock = stackalloc byte[16];
        Span<byte> keystreamBlock = stackalloc byte[16];
        initialCounter.CopyTo(counterBlock);

        int offset = 0;
        while (offset < input.Length)
        {
            aes.EncryptEcb(counterBlock, keystreamBlock, PaddingMode.None);
            int chunk = Math.Min(16, input.Length - offset);
            for (int i = 0; i < chunk; i++)
            {
                output[offset + i] = (byte)(input[offset + i] ^ keystreamBlock[i]);
            }

            IncrementCounterBigEndian(counterBlock);
            offset += chunk;
        }

        return output;
    }

    private static void IncrementCounterBigEndian(Span<byte> counter16)
    {
        for (int i = 15; i >= 0; i--)
        {
            if (++counter16[i] != 0)
            {
                break;
            }
        }
    }
}
