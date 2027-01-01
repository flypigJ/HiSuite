#nullable disable warnings
using System;
using System.Collections.Generic;

namespace NearbyShare;

internal static class ExtendedHciCodec
{
	private static byte[] Wrap(ushort opcode, byte[] parameters, int? paddedLength = null)
	{
		int num = paddedLength ?? (parameters.Length + 3);
		if (num < parameters.Length + 3 || num > 255)
		{
			throw new ArgumentException("HCI 参数长度无效");
		}
		byte[] array = new byte[num];
		array[0] = (byte)opcode;
		array[1] = (byte)(opcode >> 8);
		array[2] = checked((byte)parameters.Length);
		parameters.CopyTo(array, 3);
		List<byte> list = new List<byte>();
		list.Add(2);
		list.Add(0);
		list.Add(0);
		list.Add(0);
		list.Add(0);
		list.Add(1);
		list.Add(59);
		list.Add(252);
		list.Add((byte)num);
		list.AddRange(array);
		list.Add(1);
		list.Add(2);
		list.Add(59);
		list.Add(252);
		return list.ToArray();
	}

	public static byte[] Parameters(byte instance, bool connectable = true)
	{
		byte[] array = new byte[25]
		{
			instance,
			(byte)(connectable ? 19 : 16),
			0,
			80,
			0,
			0,
			80,
			0,
			0,
			7,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0
		};
		if (!connectable)
		{
			array[19] = 127;
		}
		array[20] = 1;
		array[22] = 1;
		return Wrap(8246, array);
	}

	public static byte[] Data(byte instance, byte[] ad, bool scanResponse)
	{
		if (ad.Length > 31)
		{
			throw new ArgumentException("传统广播超过 31 字节");
		}
		int opcode = (scanResponse ? 8248 : 8247);
		List<byte> list = new List<byte>();
		list.Add(instance);
		list.Add(3);
		list.Add(0);
		list.Add((byte)ad.Length);
		list.AddRange(ad);
		return Wrap((ushort)opcode, list.ToArray(), 38);
	}

	public static byte[] Enable(byte instance, bool enabled, ushort duration10Ms = 0)
	{
		return Wrap(8249, new byte[6]
		{
			enabled ? ((byte)1) : ((byte)0),
			1,
			instance,
			(byte)duration10Ms,
			(byte)(duration10Ms >> 8),
			0
		});
	}

	public static byte[] Remove(byte instance)
	{
		return Wrap(8252, new byte[1] { instance });
	}
}
