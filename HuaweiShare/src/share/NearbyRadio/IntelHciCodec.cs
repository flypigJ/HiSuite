#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace NearbyShare;

internal static class IntelHciCodec
{
	public const uint Ioctl = 4259920u;

	public static byte[] Command(byte subcommand, byte[] payload)
	{
		int num = payload.Length;
		if ((num < 1 || num > 255) ? true : false)
		{
			throw new ArgumentException("HCI 参数长度无效");
		}
		byte[] array = payload.ToArray();
		array[0] = subcommand;
		List<byte> list = new List<byte>();
		list.Add(2);
		list.Add(0);
		list.Add(0);
		list.Add(0);
		list.Add(0);
		list.Add(1);
		list.Add(84);
		list.Add(253);
		list.Add((byte)array.Length);
		list.AddRange(array);
		list.Add(1);
		list.Add(2);
		list.Add(84);
		list.Add(253);
		return list.ToArray();
	}

	public static byte[] Parameters(byte instance, bool scanResponse)
	{
		return Command(1, new byte[24]
		{
			0,
			80,
			0,
			80,
			0,
			(byte)(scanResponse ? 2 : 3),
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
			7,
			0,
			instance,
			0
		});
	}

	public static byte[] Data(byte instance, byte[] ad, bool scanResponse)
	{
		int num = ad.Length;
		if ((num < 1 || num > 31) ? true : false)
		{
			throw new ArgumentException("HCI 传统广播长度无效");
		}
		byte[] array = new byte[34];
		array[1] = (byte)ad.Length;
		ad.CopyTo(array, 2);
		array[33] = instance;
		return Command((byte)(scanResponse ? 3 : 2), array);
	}

	public static byte[] Enable(byte instance, bool enabled)
	{
		return Command(5, new byte[3]
		{
			0,
			enabled ? ((byte)1) : ((byte)0),
			instance
		});
	}

	public static byte[] Manufacturer(byte[] payload)
	{
		int num = payload.Length;
		if ((num < 1 || num > 27) ? true : false)
		{
			throw new ArgumentException("厂家字段长度无效");
		}
		List<byte> list = new List<byte>();
		list.Add((byte)(payload.Length + 3));
		list.Add(byte.MaxValue);
		list.Add(125);
		list.Add(2);
		list.AddRange(payload);
		return list.ToArray();
	}

	public static byte[] Service(byte[] payload)
	{
		int num = payload.Length;
		if ((num < 1 || num > 27) ? true : false)
		{
			throw new ArgumentException("服务字段长度无效");
		}
		List<byte> list = new List<byte>();
		list.Add((byte)(payload.Length + 3));
		list.Add(22);
		list.Add(53);
		list.Add(254);
		list.AddRange(payload);
		return list.ToArray();
	}

	public static byte ControllerStatus(byte[] response, int returned)
	{
		if (returned < 18 || returned > response.Length)
		{
			throw new IOException("HCI 响应不完整");
		}
		uint num = BitConverter.ToUInt32(response, 8);
		if (num < 6 || num > returned - 12 || response[12] != 14 || response[13] < 4 || response[13] + 2 > num || response[15] != 84 || response[16] != 253)
		{
			throw new IOException("HCI 响应格式尚未验证，停止广播测试");
		}
		return response[17];
	}
}
