#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;

namespace NearbyShare;

internal sealed class FrameStream
{
	private byte[] pending = Array.Empty<byte>();

	public IReadOnlyList<Frame> Feed(ReadOnlySpan<byte> chunk)
	{
		if (pending.Length + chunk.Length > 1049600)
		{
			throw new InvalidDataException("待处理数据过大");
		}
		byte[] array = pending;
		ReadOnlySpan<byte> readOnlySpan = chunk;
		int num = 0;
		byte[] array2 = new byte[array.Length + readOnlySpan.Length];
		ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array);
		readOnlySpan2.CopyTo(new Span<byte>(array2).Slice(num, readOnlySpan2.Length));
		num += readOnlySpan2.Length;
		readOnlySpan.CopyTo(new Span<byte>(array2).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		pending = array2;
		List<Frame> list = new List<Frame>();
		int num2 = 0;
		while (num2 < pending.Length)
		{
			try
			{
				list.Add(Protocol.Read(pending.AsSpan(num2), out var consumed));
				num2 += consumed;
			}
			catch (EndOfStreamException)
			{
				break;
			}
		}
		pending = pending[num2..];
		return list;
	}
}
