using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HwCommShare.Independent;

/// <summary>EncryptInner's ordinary-session envelope, using an already negotiated key.</summary>
public static class SoftBusSessionCipher
{
    public const int MaximumPlaintextLength = 256 * 1024;
    public const int Overhead = 32;

    public static byte[] Encrypt(ReadOnlySpan<byte> sessionKey, long authSeq, ReadOnlySpan<byte> plaintext)
    {
        ValidateKey(sessionKey);
        if (plaintext.Length is <= 0 or > MaximumPlaintextLength)
            throw new ArgumentOutOfRangeException(nameof(plaintext));
        byte[] result = new byte[plaintext.Length + Overhead];
        uint keyIndex = unchecked((uint)authSeq);
        BinaryPrimitives.WriteUInt32LittleEndian(result, keyIndex);
        Span<byte> nonce = result.AsSpan(4, 12);
        RandomNumberGenerator.Fill(nonce);
        BinaryPrimitives.WriteUInt32LittleEndian(nonce, keyIndex);
        using var aes = new AesGcm(sessionKey, 16);
        aes.Encrypt(nonce, plaintext, result.AsSpan(16, plaintext.Length), result.AsSpan(16 + plaintext.Length, 16));
        return result;
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> sessionKey, long authSeq, ReadOnlySpan<byte> envelope)
    {
        ValidateKey(sessionKey);
        if (envelope.Length <= Overhead || envelope.Length > MaximumPlaintextLength + Overhead)
            throw new InvalidDataException("Invalid encrypted session envelope length.");
        if (BinaryPrimitives.ReadUInt32LittleEndian(envelope) != unchecked((uint)authSeq))
            throw new InvalidDataException("Session envelope key index mismatch.");
        byte[] plaintext = new byte[envelope.Length - Overhead];
        try
        {
            using var aes = new AesGcm(sessionKey, 16);
            // Source decrypt uses the transmitted nonce, without reconstructing it from the index.
            aes.Decrypt(envelope.Slice(4, 12), envelope.Slice(16, plaintext.Length), envelope[^16..], plaintext);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 32))
            throw new ArgumentException("SoftBus session AES key must contain 16 or 32 bytes.", nameof(key));
    }
}
