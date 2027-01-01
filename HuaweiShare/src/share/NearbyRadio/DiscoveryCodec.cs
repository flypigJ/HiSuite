#nullable disable warnings
using System;
using System.IO;
using System.Linq;
using System.Text;

namespace NearbyShare;

internal static class DiscoveryCodec
{
	public static readonly Guid ServiceUuid = new Guid("0000FE35-0000-1000-8000-00805F9B34FB");

	public const ushort CompanyId = 637;

	public static SharePeer Parse(ulong address, string addressType, short rssi, DateTimeOffset seen, string carrier, byte[] payload)
	{
		if (payload.Length == 0)
		{
			throw new InvalidDataException("发现数据为空");
		}
		byte b = payload[0];
		int i = ((b != 14) ? 1 : 9);
		string text = null;
		byte[] publicHash = null;
		bool flag = (((uint)(b - 14) <= 1u || (uint)(b - 30) <= 1u) ? true : false);
		string text2 = (flag ? "Known" : "Unsupported");
		if (text2 == "Known")
		{
			if (i > payload.Length)
			{
				throw new InvalidDataException("发现头不完整");
			}
			int num;
			for (; i < payload.Length; i += num)
			{
				byte b2 = payload[i++];
				if (b2 == 0)
				{
					break;
				}
				num = b2 & 0x1F;
				int num2 = b2 >> 5;
				if (num > payload.Length - i)
				{
					throw new InvalidDataException("发现字段不完整");
				}
				Span<byte> span = payload.AsSpan(i, num);
				if (((uint)(num2 - 2) <= 1u || num2 == 5) ? true : false)
				{
					try
					{
						string text3 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(span);
						if (text3.All((char c) => !char.IsControl(c)) && text == null)
						{
							text = text3;
						}
					}
					catch (DecoderFallbackException)
					{
					}
				}
				if (num2 == 7 && num == 20)
				{
					publicHash = span.ToArray();
				}
			}
		}
		return new SharePeer(address, addressType, rssi, seen, carrier, b, text, publicHash, payload.Length, text2);
	}
}
