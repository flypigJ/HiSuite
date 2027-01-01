#nullable disable warnings
using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NearbyShare;

internal sealed class DtcpWire(Stream stream) : IDisposable
{
	private readonly byte[] buffer = new byte[4096];

	private int start;

	private int end;

	private bool stopped;

	private static readonly UTF8Encoding Utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	private async ValueTask<byte[]> ReadBytesAsync(int count, CancellationToken token)
	{
		ObjectDisposedException.ThrowIf(stopped, this);
		if (count < 0 || count > 1048576)
		{
			throw new InvalidDataException("DTCP 读取长度无效");
		}
		byte[] bytes = new byte[count];
		int num;
		for (int offset = 0; offset < count; offset += num)
		{
			if (start == end)
			{
				start = 0;
				end = await stream.ReadAsync(buffer, token);
				if (end == 0)
				{
					throw new EndOfStreamException("DTCP 数据未接收完整");
				}
			}
			num = Math.Min(count - offset, end - start);
			buffer.AsSpan(start, num).CopyTo(bytes.AsSpan(offset));
			start += num;
		}
		return bytes;
	}

	public async Task<byte[]> ReadLineAsync(CancellationToken token = default(CancellationToken), int maximumBytes = 4096)
	{
		if ((maximumBytes < 1 || maximumBytes > 65536) ? true : false)
		{
			throw new ArgumentOutOfRangeException("maximumBytes");
		}
		using MemoryStream line = new MemoryStream();
		while (true)
		{
			byte b = (await ReadBytesAsync(1, token))[0];
			if (b == 10)
			{
				return line.ToArray();
			}
			if (line.Length >= maximumBytes)
			{
				break;
			}
			line.WriteByte(b);
		}
		throw new InvalidDataException("DTCP 控制行过长");
	}

	public async Task WriteLineAsync(string line, CancellationToken token = default(CancellationToken))
	{
		ObjectDisposedException.ThrowIf(stopped, this);
		if (line.Contains('\n'))
		{
			throw new InvalidDataException("DTCP 控制行含换行");
		}
		byte[] bytes = Utf8.GetBytes(line);
		if (bytes.Length > 4096)
		{
			throw new InvalidDataException("DTCP 控制行过长");
		}
		await stream.WriteAsync(bytes, token);
		await stream.WriteAsync(new byte[1] { 10 }, token);
	}

	public async Task<string> ReadUtfAsync(CancellationToken token = default(CancellationToken))
	{
		int num = BinaryPrimitives.ReadUInt16BigEndian(await ReadBytesAsync(2, token));
		if (num > 32767)
		{
			throw new InvalidDataException("DTCP UTF 文本过长");
		}
		byte[] bytes = await ReadBytesAsync(num, token);
		return Utf8.GetString(bytes);
	}

	public async Task WriteUtfAsync(string value, CancellationToken token = default(CancellationToken))
	{
		ObjectDisposedException.ThrowIf(stopped, this);
		byte[] bytes = Utf8.GetBytes(value);
		if (bytes.Length > 32767)
		{
			throw new InvalidDataException("DTCP UTF 文本过长");
		}
		byte[] array = new byte[2];
		BinaryPrimitives.WriteUInt16BigEndian(array, (ushort)bytes.Length);
		await stream.WriteAsync(array, token);
		await stream.WriteAsync(bytes, token);
	}

	public static int ParseVersion(byte[] line)
	{
		ReadOnlySpan<byte> value = "Huawei.DTCP.Version:"u8;
		if (!((ReadOnlySpan<byte>)line.AsSpan()).StartsWith(value) || line.Length == value.Length)
		{
			throw new InvalidDataException("DTCP 版本标识无效");
		}
		ReadOnlySpan<byte> readOnlySpan = line.AsSpan(value.Length);
		if (!Utf8Parser.TryParse(readOnlySpan, out int value2, out int bytesConsumed, '\0') || bytesConsumed != readOnlySpan.Length || value2 < 0 || readOnlySpan.IndexOfAnyExceptInRange<byte>(48, 57) >= 0)
		{
			throw new InvalidDataException("DTCP 版本数字无效");
		}
		return value2;
	}

	public async Task<DtcpFileOffer> ReadFileOfferAsync(CancellationToken token = default(CancellationToken))
	{
		long id = BinaryPrimitives.ReadInt64BigEndian(await ReadBytesAsync(8, token));
		int num = BinaryPrimitives.ReadInt32BigEndian(await ReadBytesAsync(4, token));
		long opaqueId = id;
		int shareKind = num;
		return new DtcpFileOffer(opaqueId, shareKind, await ReadFilePreviewAsync(token));
	}

	private async Task<DtcpFilePreview> ReadFilePreviewAsync(CancellationToken token)
	{
		MemoryStream body = new MemoryStream();
		try
		{
			int num = BinaryPrimitives.ReadInt32BigEndian(await Take(4));
			if (num != 2)
			{
				throw new NotSupportedException($"尚未实现 DTCP 预览类型 {num}");
			}
			for (int i = 0; i < 5; i++)
			{
				await Text();
			}
			await Take(8);
			int declared = BinaryPrimitives.ReadInt32BigEndian(await Take(4));
			int count = BinaryPrimitives.ReadInt32BigEndian(await Take(4));
			bool flag = ((count < 1 || count > 1000) ? true : false);
			if (flag || declared != count)
			{
				throw new InvalidDataException("DTCP 预览文件数量无效");
			}
			for (int i = 0; i < count; i++)
			{
				await Text();
				await Text();
				await Text();
				await Take(8);
				await Text();
			}
			return DtcpPreview.ReadFileBody(body.ToArray());
		}
		finally
		{
			if (body != null)
			{
				((IDisposable)body).Dispose();
			}
		}
		async Task<byte[]> Take(int num2)
		{
			if (num2 > 1048576 - body.Length)
			{
				throw new InvalidDataException("DTCP 预览过大");
			}
			byte[] array = await ReadBytesAsync(num2, token);
			body.Write(array);
			return array;
		}
		async Task Text()
		{
			int num2 = BinaryPrimitives.ReadUInt16BigEndian(await Take(2));
			if (num2 > 32767)
			{
				throw new InvalidDataException("DTCP 预览文本过长");
			}
			await Take(num2);
		}
	}

	public void Dispose()
	{
		stopped = true;
		CryptographicOperations.ZeroMemory(buffer);
	}
}
