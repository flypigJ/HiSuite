#nullable disable warnings
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace NearbyShare;

internal static class Protocol
{
	public const int MaximumPayload = 1048576;

	public static byte[] Ea(uint value)
	{
		if (value > 268435455)
		{
			throw new InvalidDataException("EA 超出范围");
		}
		List<byte> list = new List<byte>();
		do
		{
			byte b = (byte)(value & 0x7F);
			value >>= 7;
			list.Add((byte)(b | ((value == 0) ? 128 : 0)));
		}
		while (value != 0);
		return list.ToArray();
	}

	public static uint ReadEa(ReadOnlySpan<byte> data, ref int offset)
	{
		uint num = 0u;
		for (int i = 0; i < 4; i++)
		{
			if (offset >= data.Length)
			{
				throw new EndOfStreamException();
			}
			byte b = data[offset++];
			num |= (uint)((b & 0x7F) << i * 7);
			if ((b & 0x80) != 0)
			{
				return num;
			}
		}
		throw new InvalidDataException("EA 缺少结束位");
	}

	public static byte[] Tlv(uint tag, ReadOnlySpan<byte> data)
	{
		byte[] array = Ea(tag);
		byte[] array2 = Ea((uint)data.Length);
		ReadOnlySpan<byte> readOnlySpan = data;
		int num = 0;
		byte[] array3 = new byte[array.Length + array2.Length + readOnlySpan.Length];
		ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array);
		readOnlySpan2.CopyTo(new Span<byte>(array3).Slice(num, readOnlySpan2.Length));
		num += readOnlySpan2.Length;
		ReadOnlySpan<byte> readOnlySpan3 = new ReadOnlySpan<byte>(array2);
		readOnlySpan3.CopyTo(new Span<byte>(array3).Slice(num, readOnlySpan3.Length));
		num += readOnlySpan3.Length;
		readOnlySpan.CopyTo(new Span<byte>(array3).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		return array3;
	}

	public static Field ReadField(ReadOnlySpan<byte> data, ref int offset)
	{
		uint tag = ReadEa(data, ref offset);
		uint num = ReadEa(data, ref offset);
		if (num > 1048576)
		{
			throw new InvalidDataException("TLV 超出大小限制");
		}
		if (num > data.Length - offset)
		{
			throw new EndOfStreamException();
		}
		Field result = new Field(tag, data.Slice(offset, (int)num).ToArray());
		offset += (int)num;
		return result;
	}

	public static IReadOnlyList<Field> Fields(byte[] data)
	{
		List<Field> list = new List<Field>();
		int offset = 0;
		while (offset < data.Length)
		{
			if (list.Count >= 256)
			{
				throw new InvalidDataException("控制字段过多");
			}
			list.Add(ReadField(data, ref offset));
		}
		return list;
	}

	public static ushort Crc(ReadOnlySpan<byte> data)
	{
		ushort num = 0;
		ReadOnlySpan<byte> readOnlySpan = data;
		for (int i = 0; i < readOnlySpan.Length; i++)
		{
			byte b = readOnlySpan[i];
			num ^= b;
			for (int j = 0; j < 8; j++)
			{
				num = (ushort)((num >> 1) ^ (((num & 1) != 0) ? 40961 : 0));
			}
		}
		return num;
	}

	public static byte[] Pack(uint type, uint flag, byte[] payload, byte[]? key = null)
	{
		if (payload.Length > 1048576)
		{
			throw new InvalidDataException("CCMP 超出大小限制");
		}
		byte[] array = flag switch
		{
			0u => Array.Empty<byte>(),
			1u => RandomNumberGenerator.GetBytes(8),
			2u => RandomNumberGenerator.GetBytes(16),
			_ => throw new InvalidDataException("未知加密模式"),
		};
		byte[] array2 = ((flag == 0) ? Array.Empty<byte>() : Tlv(1u, array));
		byte[] array3 = ((flag == 0) ? payload : ShareCrypto.Cfb(flag, key, array, payload, decrypt: false));
		List<byte> list = new List<byte>();
		list.Add(127);
		list.AddRange(Ea(type));
		list.AddRange(Tlv(flag, array2));
		list.AddRange(Ea((uint)array3.Length));
		list.AddRange(array3);
		byte[] array4 = list.ToArray();
		byte[] array5 = new byte[array4.Length + 2];
		array4.CopyTo(array5, 0);
		BinaryPrimitives.WriteUInt16LittleEndian(array5.AsSpan(array4.Length), Crc(array4));
		return array5;
	}

	public static Frame Read(ReadOnlySpan<byte> data, out int consumed)
	{
		if (data.IsEmpty)
		{
			throw new EndOfStreamException();
		}
		if (data[0] != 127)
		{
			throw new InvalidDataException("CCMP 起始字节错误");
		}
		int offset = 1;
		uint type = ReadEa(data, ref offset);
		Field field = ReadField(data, ref offset);
		uint num = ReadEa(data, ref offset);
		if (num > 1048576)
		{
			throw new InvalidDataException("CCMP 超出大小限制");
		}
		int num2 = checked(offset + (int)num);
		if (num2 + 2 > data.Length)
		{
			throw new EndOfStreamException();
		}
		if (Crc(data.Slice(0, num2)) != BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(num2, 2)))
		{
			throw new InvalidDataException("CCMP CRC 错误");
		}
		consumed = num2 + 2;
		return new Frame(type, field.Tag, field.Value, data.Slice(offset, (int)num).ToArray());
	}

	public static byte[] Decrypt(Frame frame, byte[]? key)
	{
		if (frame.Flag == 0)
		{
			if (frame.Header.Length != 0)
			{
				throw new InvalidDataException("明文帧带有加密头");
			}
			return frame.Payload.ToArray();
		}
		int offset = 0;
		Field field = ReadField(frame.Header, ref offset);
		if (field.Tag != 1 || offset != frame.Header.Length)
		{
			throw new InvalidDataException("加密参数错误");
		}
		return ShareCrypto.Cfb(frame.Flag, key, field.Value, frame.Payload, decrypt: true);
	}
}
