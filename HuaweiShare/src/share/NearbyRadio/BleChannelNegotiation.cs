#nullable disable warnings
using System;
using System.Linq;

namespace NearbyShare;

internal static class BleChannelNegotiation
{
	public static byte[] Respond(ChannelRequest request, uint frequency = 0u, byte role = 1)
	{
		if ((uint)(role - 1) > 1u)
		{
			throw new ArgumentOutOfRangeException("role");
		}
		if (frequency != 0 && (frequency < 2400 || frequency > 7125))
		{
			throw new ArgumentOutOfRangeException("frequency");
		}
		uint requestedChannel = request.RequestedChannel;
		bool flag = ((requestedChannel == 0 || requestedChannel == 3) ? true : false);
		bool flag2 = flag && request.Capabilities.Any((Field f) => f.Tag == 3);
		Field[] array;
		if (!flag2)
		{
			array = Array.Empty<Field>();
		}
		else
		{
			array = new Field[1];
			Field[] obj = array;
			object value;
			if (frequency == 0)
			{
				value = new byte[1] { role };
			}
			else
			{
				byte b = role;
				byte[] array2 = Protocol.Ea(frequency);
				int num = 0;
				byte[] array3 = new byte[1 + array2.Length];
				array3[num] = b;
				num++;
				ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array2);
				readOnlySpan.CopyTo(new Span<byte>(array3).Slice(num, readOnlySpan.Length));
				num += readOnlySpan.Length;
				value = array3;
			}
			obj[0] = new Field(3u, (byte[])value);
		}
		Field[] selected = array;
		uint[] commonCapabilities = request.CommonCapabilities?.Select((uint code) => (code != 101100) ? 101101u : 101100u).ToArray();
		return DataNegotiation.EncodeResponse(new ChannelResponse(request.RequestedChannel, flag2 ? 1u : 2u, selected, commonCapabilities));
	}
}
