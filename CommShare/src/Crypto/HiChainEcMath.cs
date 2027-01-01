using System.Security.Cryptography;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace HwCommShare.Independent.Protocol;

public static class HiChainEcMath
{
    private static readonly BigInteger P = BigInteger.One.ShiftLeft(255).Subtract(BigInteger.ValueOf(19));
    private static readonly BigInteger A = BigInteger.ValueOf(486662);

    // Exact OpenHarmony OpensslHashToPoint mapping from crypto_hash_to_point.c.
    // Arithmetic is delegated to BouncyCastle; output is a little-endian Montgomery u coordinate.
    public static byte[] HashToPoint(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != 32) throw new ArgumentException("HashToPoint input must be 32 bytes.");
        var input = hash.ToArray(); input[31] &= 0x3f; Array.Reverse(input);
        var value = new BigInteger(1, input);
        var denominator = value.Multiply(value).Multiply(BigInteger.Two).Add(BigInteger.One).Mod(P);
        var b = P.Subtract(A).Multiply(denominator.ModInverse(P)).Mod(P);
        var a = b.Multiply(b).Multiply(b).Add(A.Multiply(b).Multiply(b)).Add(b).Mod(P);
        var q = P.Subtract(BigInteger.One).ShiftRight(1);
        var candidate = P.Subtract(b).Subtract(A).Mod(P);
        if (q.CompareTo(a.ModPow(q, P)) > 0) candidate = b;
        var output = new byte[32]; var encoded = candidate.ToByteArrayUnsigned();
        encoded.CopyTo(output, 32 - encoded.Length); Array.Reverse(output);
        CryptographicOperations.ZeroMemory(input);
        return output;
    }

    public static byte[] NewEphemeralPrivate()
    {
        var value = RandomNumberGenerator.GetBytes(32);
        // Reproduce GenerateEsk's byte masks before HUKS/X25519 applies RFC7748 decoding.
        value[31] &= 0xf8; value[0] &= 0x7f; value[0] |= 0x40;
        return value;
    }

    public static byte[] Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicPoint)
    {
        if (privateKey.Length != 32 || publicPoint.Length != 32) throw new ArgumentException("X25519 values must be 32 bytes.");
        var secret = privateKey.ToArray(); var point = publicPoint.ToArray(); var result = new byte[32];
        try
        {
            if (!X25519.CalculateAgreement(secret, 0, point, 0, result, 0))
                throw new CryptographicException("Invalid or low-order X25519 public point.");
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }
}
