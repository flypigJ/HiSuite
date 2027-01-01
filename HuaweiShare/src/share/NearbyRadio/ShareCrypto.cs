#nullable disable warnings
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NearbyShare;

internal static class ShareCrypto
{
	private static readonly byte[] StaticRoot = Convert.FromHexString("d0bdf001cdf836394b1821606c58e3b8");

	public static byte[] Cfb(uint flag, byte[]? sessionKey, byte[] nonce, byte[] input, bool decrypt)
	{
		byte[] array;
		byte[] array2;
		byte[] array3;
		if (flag == 1 && nonce.Length == 8)
		{
			array = HMACSHA256.HashData(StaticRoot, nonce);
			array2 = array[..16];
			array3 = array[16..];
		}
		else
		{
			if (flag != 2 || nonce.Length != 16 || sessionKey == null || sessionKey.Length != 32)
			{
				throw new CryptographicException("缺少有效会话密钥或 nonce");
			}
			array = HMACSHA256.HashData(nonce.AsSpan(0, 8), sessionKey);
			array2 = array.ToArray();
			array3 = nonce.ToArray();
		}
		try
		{
			using Aes aes = Aes.Create();
			aes.Key = array2;
			byte[] array4 = new byte[input.Length];
			for (int i = 0; i < input.Length; i += 16)
			{
				byte[] array5 = aes.EncryptEcb(array3, PaddingMode.None);
				int num = Math.Min(16, input.Length - i);
				for (int j = 0; j < num; j++)
				{
					array4[i + j] = (byte)(input[i + j] ^ array5[j]);
				}
				if (num == 16)
				{
					Array.Copy(decrypt ? ((Array)input) : ((Array)array4), i, array3, 0, 16);
				}
				CryptographicOperations.ZeroMemory(array5);
			}
			return array4;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(array);
			CryptographicOperations.ZeroMemory(array2);
			CryptographicOperations.ZeroMemory(array3);
		}
	}

	public static byte[] PublicHash(byte[] der)
	{
		if (der.Length < 16 || der.Length > 8192)
		{
			throw new CryptographicException("公钥长度错误");
		}
		using RSA rSA = RSA.Create();
		rSA.ImportSubjectPublicKeyInfo(der, out var bytesRead);
		if (bytesRead != der.Length)
		{
			throw new CryptographicException("公钥后有多余数据");
		}
		return HMACSHA256.HashData(der.AsSpan(0, 16), der)[..20];
	}

	public static void VerifyPublicHash(byte[] der, byte[] expected)
	{
		if (expected.Length != 20 || !CryptographicOperations.FixedTimeEquals(PublicHash(der), expected))
		{
			throw new CryptographicException("公钥与发现摘要不一致");
		}
	}

	private static byte[] Mask(byte[] seed, int length)
	{
		byte[] array = new byte[length];
		byte[] array2 = new byte[seed.Length + 4];
		seed.CopyTo(array2, 0);
		int num = 0;
		int num2 = 0;
		while (num < length)
		{
			BinaryPrimitives.WriteUInt32BigEndian(array2.AsSpan(seed.Length), (uint)num2);
			byte[] sourceArray = SHA1.HashData(array2);
			int num3 = Math.Min(20, length - num);
			Array.Copy(sourceArray, 0, array, num, num3);
			num += num3;
			num2++;
		}
		return array;
	}

	private static byte[] Xor(byte[] first, byte[] second)
	{
		return first.Zip(second, (byte a, byte b) => (byte)(a ^ b)).ToArray();
	}

	public static byte[] EncodeOaep(byte[] message, int modulusLength, byte[]? seed = null)
	{
		if (modulusLength < 66 || message.Length > modulusLength - 66)
		{
			throw new CryptographicException("RSA 消息过长");
		}
		if (seed == null)
		{
			seed = RandomNumberGenerator.GetBytes(32);
		}
		if (seed.Length != 32)
		{
			throw new CryptographicException("RSA seed 长度错误");
		}
		List<byte> list = new List<byte>();
		list.AddRange(SHA256.HashData(default(ReadOnlySpan<byte>)));
		list.AddRange(new byte[modulusLength - message.Length - 66]);
		list.Add(1);
		list.AddRange(message);
		byte[] array = list.ToArray();
		byte[] array2 = Xor(array, Mask(seed, array.Length));
		byte b = 0;
		byte[] array3 = Xor(seed, Mask(array2, 32));
		byte[] array4 = array2;
		int num = 0;
		byte[] array5 = new byte[1 + (array3.Length + array4.Length)];
		array5[num] = b;
		num++;
		ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array3);
		readOnlySpan.CopyTo(new Span<byte>(array5).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array4);
		readOnlySpan2.CopyTo(new Span<byte>(array5).Slice(num, readOnlySpan2.Length));
		num += readOnlySpan2.Length;
		CryptographicOperations.ZeroMemory(array);
		return array5;
	}

	public static byte[] DecodeOaep(byte[] encoded)
	{
		if (encoded.Length < 66)
		{
			throw new CryptographicException("RSA 消息无效");
		}
		byte[] subArray = encoded[33..];
		byte[] array = Xor(encoded[1..33], Mask(subArray, 32));
		byte[] array2 = Xor(subArray, Mask(array, subArray.Length));
		try
		{
			bool flag = (encoded[0] == 0) & CryptographicOperations.FixedTimeEquals(array2.AsSpan(0, 32), SHA256.HashData(default(ReadOnlySpan<byte>)));
			int num = -1;
			for (int i = 32; i < array2.Length; i++)
			{
				if (num < 0)
				{
					if (array2[i] == 1)
					{
						num = i;
					}
					else if (array2[i] != 0)
					{
						flag = false;
					}
				}
			}
			if (!flag || num < 0)
			{
				throw new CryptographicException("RSA 消息无效");
			}
			return array2[(num + 1)..];
		}
		finally
		{
			CryptographicOperations.ZeroMemory(array);
			CryptographicOperations.ZeroMemory(array2);
		}
	}

	public static byte[] RsaEncrypt(byte[] publicDer, byte[] message)
	{
		using RSA rSA = RSA.Create();
		rSA.ImportSubjectPublicKeyInfo(publicDer, out var bytesRead);
		if (bytesRead != publicDer.Length || rSA.KeySize < 2048 || rSA.KeySize > 4096)
		{
			throw new CryptographicException("RSA 公钥不支持");
		}
		RSAParameters rSAParameters = rSA.ExportParameters(includePrivateParameters: false);
		int num = rSAParameters.Modulus.Length;
		byte[] array = EncodeOaep(message, num);
		try
		{
			byte[] array2 = BigInteger.ModPow(new BigInteger(array, isUnsigned: true, isBigEndian: true), new BigInteger(rSAParameters.Exponent, isUnsigned: true, isBigEndian: true), new BigInteger(rSAParameters.Modulus, isUnsigned: true, isBigEndian: true)).ToByteArray(isUnsigned: true, isBigEndian: true);
			byte[] array3 = new byte[num];
			array2.CopyTo(array3, num - array2.Length);
			return array3;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(array);
		}
	}

	public static byte[] RsaDecrypt(RSA rsa, byte[] ciphertext)
	{
		if (ciphertext.Length != rsa.KeySize / 8)
		{
			throw new CryptographicException("RSA 密文长度错误");
		}
		RSAParameters rSAParameters = rsa.ExportParameters(includePrivateParameters: true);
		byte[] array = new byte[24 + rSAParameters.Exponent.Length + rSAParameters.Modulus.Length + rSAParameters.P.Length + rSAParameters.Q.Length];
		uint[] array2 = new uint[6]
		{
			843141970u,
			(uint)rsa.KeySize,
			(uint)rSAParameters.Exponent.Length,
			(uint)rSAParameters.Modulus.Length,
			(uint)rSAParameters.P.Length,
			(uint)rSAParameters.Q.Length
		};
		for (int i = 0; i < array2.Length; i++)
		{
			BinaryPrimitives.WriteUInt32LittleEndian(array.AsSpan(i * 4), array2[i]);
		}
		int num = 24;
		byte[][] array3 = new byte[4][] { rSAParameters.Exponent, rSAParameters.Modulus, rSAParameters.P, rSAParameters.Q };
		foreach (byte[] array4 in array3)
		{
			array4.CopyTo(array, num);
			num += array4.Length;
		}
		nint handle = IntPtr.Zero;
		nint key = IntPtr.Zero;
		byte[] array5 = new byte[ciphertext.Length];
		try
		{
			Check(BCryptOpenAlgorithmProvider(out handle, "RSA", null, 0));
			Check(BCryptImportKeyPair(handle, IntPtr.Zero, "RSAPRIVATEBLOB", out key, array, array.Length, 0));
			Check(BCryptDecrypt(key, ciphertext, ciphertext.Length, IntPtr.Zero, IntPtr.Zero, 0, array5, array5.Length, out var size, 1));
			if (size != array5.Length)
			{
				throw new CryptographicException("RSA 消息无效");
			}
			return DecodeOaep(array5);
		}
		finally
		{
			if (key != IntPtr.Zero)
			{
				BCryptDestroyKey(key);
			}
			if (handle != IntPtr.Zero)
			{
				BCryptCloseAlgorithmProvider(handle, 0);
			}
			CryptographicOperations.ZeroMemory(array);
			CryptographicOperations.ZeroMemory(array5);
			array3 = new byte[6][] { rSAParameters.P, rSAParameters.Q, rSAParameters.D, rSAParameters.DP, rSAParameters.DQ, rSAParameters.InverseQ };
			foreach (byte[] array6 in array3)
			{
				if (array6 != null)
				{
					CryptographicOperations.ZeroMemory(array6);
				}
			}
		}
	}

	private static void Check(int status)
	{
		if (status < 0)
		{
			throw new CryptographicException($"Windows RSA 错误 0x{status:X8}");
		}
	}

	[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
	private static extern int BCryptOpenAlgorithmProvider(out nint handle, string algorithm, string? implementation, int flags);

	[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
	private static extern int BCryptImportKeyPair(nint algorithm, nint importKey, string type, out nint key, byte[] blob, int length, int flags);

	[DllImport("bcrypt.dll")]
	private static extern int BCryptDecrypt(nint key, byte[] input, int length, nint padding, nint iv, int ivLength, [Out] byte[] output, int capacity, out int size, int flags);

	[DllImport("bcrypt.dll")]
	private static extern int BCryptDestroyKey(nint key);

	[DllImport("bcrypt.dll")]
	private static extern int BCryptCloseAlgorithmProvider(nint algorithm, int flags);
}
