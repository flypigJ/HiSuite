#nullable disable warnings
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace NearbyShare;

internal static class DtcpPreview
{
	private static readonly UTF8Encoding Utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	private const int MaxFiles = 1000;

	public const int MaxBodyBytes = 1048576;

	public static DtcpFilePreview ReadFileBody(byte[] body)
	{
		if (body.Length > 1048576)
		{
			throw new InvalidDataException("文件预览过大");
		}
		MemoryStream stream = new MemoryStream(body, writable: false);
		try
		{
			if (ReadInt() != 2)
			{
				throw new NotSupportedException("尚未实现此文件预览类型");
			}
			string header = ReadUtf();
			string header2 = ReadUtf();
			string header3 = ReadUtf();
			string header4 = ReadUtf();
			string displayName = ReadUtf();
			long num = ReadLong();
			int num2 = ReadInt();
			int num3 = ReadInt();
			bool flag = num < 0;
			if (!flag)
			{
				bool flag2 = ((num3 < 1 || num3 > 1000) ? true : false);
				flag = flag2;
			}
			if (flag || num2 != num3)
			{
				throw new InvalidDataException("文件预览数量或大小无效");
			}
			List<DtcpFileItem> list = new List<DtcpFileItem>(num3);
			long num4 = 0L;
			for (int i = 0; i < num3; i++)
			{
				string slot = ReadUtf();
				string slot2 = ReadUtf();
				string slot3 = ReadUtf();
				long num5 = ReadLong();
				string slot4 = ReadUtf();
				if (num5 < 0)
				{
					throw new InvalidDataException("文件大小无效");
				}
				try
				{
					num4 = checked(num4 + num5);
				}
				catch (OverflowException)
				{
					throw new InvalidDataException("文件总大小溢出");
				}
				list.Add(new DtcpFileItem(slot, slot2, slot3, num5, slot4));
			}
			if (num4 != num || stream.Position != stream.Length)
			{
				throw new InvalidDataException("文件预览大小不一致或有多余数据");
			}
			return new DtcpFilePreview(header, header2, header3, header4, displayName, num, list);
		}
		finally
		{
			if (stream != null)
			{
				((IDisposable)stream).Dispose();
			}
		}
		int ReadInt()
		{
			Span<byte> span = stackalloc byte[4];
			stream.ReadExactly(span);
			return BinaryPrimitives.ReadInt32BigEndian(span);
		}
		long ReadLong()
		{
			Span<byte> span = stackalloc byte[8];
			stream.ReadExactly(span);
			return BinaryPrimitives.ReadInt64BigEndian(span);
		}
		string ReadUtf()
		{
			Span<byte> span = stackalloc byte[2];
			stream.ReadExactly(span);
			ushort num6 = BinaryPrimitives.ReadUInt16BigEndian(span);
			if (num6 > 32767)
			{
				throw new InvalidDataException("预览文本过长");
			}
			byte[] array = new byte[num6];
			stream.ReadExactly(array);
			return Utf8.GetString(array);
		}
	}

	public static byte[] WriteFileBody(DtcpFilePreview preview)
	{
		int count = preview.Items.Count;
		if ((count < 1 || count > 1000) ? true : false)
		{
			throw new ArgumentException("文件数量无效");
		}
		MemoryStream stream = new MemoryStream();
		try
		{
			WriteInt(2);
			string[] array = new string[5] { preview.Header1, preview.Header2, preview.Header3, preview.Header4, preview.DisplayName };
			for (count = 0; count < array.Length; count++)
			{
				WriteUtf(array[count]);
			}
			WriteLong(preview.TotalBytes);
			WriteInt(preview.Items.Count);
			WriteInt(preview.Items.Count);
			foreach (DtcpFileItem item in preview.Items)
			{
				WriteUtf(item.Slot1);
				WriteUtf(item.Slot2);
				WriteUtf(item.Slot3);
				WriteLong(item.Size);
				WriteUtf(item.Slot4);
			}
			byte[] array2 = stream.ToArray();
			ReadFileBody(array2);
			return array2;
		}
		finally
		{
			if (stream != null)
			{
				((IDisposable)stream).Dispose();
			}
		}
		void WriteInt(int value)
		{
			Span<byte> span = stackalloc byte[4];
			BinaryPrimitives.WriteInt32BigEndian(span, value);
			stream.Write(span);
		}
		void WriteLong(long value)
		{
			Span<byte> span = stackalloc byte[8];
			BinaryPrimitives.WriteInt64BigEndian(span, value);
			stream.Write(span);
		}
		void WriteUtf(string value)
		{
			byte[] bytes = Utf8.GetBytes(value);
			if (bytes.Length > 32767)
			{
				throw new ArgumentException("预览文本过长");
			}
			Span<byte> span = stackalloc byte[2];
			BinaryPrimitives.WriteUInt16BigEndian(span, (ushort)bytes.Length);
			stream.Write(span);
			stream.Write(bytes);
		}
	}
}
