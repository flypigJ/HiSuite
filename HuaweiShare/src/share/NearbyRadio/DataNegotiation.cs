#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace NearbyShare;

internal static class DataNegotiation
{
	private static void ReadCommon(byte[] body, ref int offset, List<uint> common)
	{
		while (offset < body.Length)
		{
			int offset2 = offset;
			if (Protocol.ReadEa(body, ref offset2) != 101)
			{
				break;
			}
			if (common.Count >= 8)
			{
				throw new InvalidDataException("公共能力字段过多");
			}
			offset = offset2;
			common.Add(Protocol.ReadEa(body, ref offset));
		}
	}

	private static byte[] CommonBytes(IReadOnlyList<uint>? common)
	{
		if (common == null)
		{
			return Array.Empty<byte>();
		}
		if (common.Count > 8)
		{
			throw new InvalidDataException("公共能力字段过多");
		}
		return common.SelectMany((uint code) => Protocol.Ea(101u).Concat(Protocol.Ea(code))).ToArray();
	}

	private static List<Field> ReadOffers(byte[] body, ref int offset, List<uint> common)
	{
		List<Field> list = new List<Field>();
		while (offset < body.Length)
		{
			ReadCommon(body, ref offset, common);
			if (offset == body.Length)
			{
				break;
			}
			if (list.Count >= 8)
			{
				throw new InvalidDataException("通道能力字段过多");
			}
			list.Add(Protocol.ReadField(body, ref offset));
		}
		return list;
	}

	public static byte[] EncodeRequest(ChannelRequest request)
	{
		ValidateOffers(request.RequestedChannel, request.Capabilities, request: true);
		List<byte> list = new List<byte>();
		list.AddRange(CommonBytes(request.CommonCapabilities));
		list.AddRange(Protocol.Ea(request.RequestedChannel));
		list.AddRange(request.Capabilities.SelectMany((Field f) => Protocol.Tlv(f.Tag, f.Value)));
		return list.ToArray();
	}

	public static ChannelRequest DecodeRequest(byte[] body)
	{
		int offset = 0;
		List<uint> list = new List<uint>();
		ReadCommon(body, ref offset, list);
		uint num = Protocol.ReadEa(body, ref offset);
		List<Field> list2 = ReadOffers(body, ref offset, list);
		ValidateOffers(num, list2, request: true);
		return new ChannelRequest(num, list2, list);
	}

	public static byte[] EncodeResponse(ChannelResponse response)
	{
		ValidateOffers(response.RequestedChannel, response.Selected, request: false);
		List<byte> list = new List<byte>();
		list.AddRange(Protocol.Ea(response.RequestedChannel));
		list.AddRange(Protocol.Ea(response.Acceptance));
		list.AddRange(response.Selected.SelectMany((Field f) => Protocol.Tlv(f.Tag, f.Value)));
		list.AddRange(CommonBytes(response.CommonCapabilities));
		return list.ToArray();
	}

	public static ChannelResponse DecodeResponse(byte[] body)
	{
		int offset = 0;
		List<uint> list = new List<uint>();
		ReadCommon(body, ref offset, list);
		uint num = Protocol.ReadEa(body, ref offset);
		uint acceptance = Protocol.ReadEa(body, ref offset);
		List<Field> list2 = ReadOffers(body, ref offset, list);
		ValidateOffers(num, list2, request: false);
		return new ChannelResponse(num, acceptance, list2, list);
	}

	private static void ValidateOffers(uint channel, IReadOnlyList<Field> fields, bool request)
	{
		if (fields.Count > 8 || fields.Select((Field f) => f.Tag).Distinct().Count() != fields.Count || fields.Any((Field f) => f.Value.Length > 4096))
		{
			throw new InvalidDataException("通道能力列表无效");
		}
		if (request && (fields.Count == 0 || (channel != 0 && (fields.Count != 1 || fields[0].Tag != channel))))
		{
			throw new InvalidDataException("请求的通道与能力列表不一致");
		}
		if (!request && fields.Count > 1)
		{
			throw new InvalidDataException("响应选择了多个通道");
		}
	}

	public static byte[] PackResource(uint command, byte[] body)
	{
		if (body.Length > 1048560)
		{
			throw new InvalidDataException("资源消息过长");
		}
		return Protocol.Tlv(command, body);
	}

	public static ResourceMessage ReadResource(byte[] payload)
	{
		IReadOnlyList<Field> readOnlyList = Protocol.Fields(payload);
		if (readOnlyList.Count != 1)
		{
			throw new InvalidDataException("资源消息缺少命令或含多余字段");
		}
		Field field = readOnlyList[0];
		return new ResourceMessage(field.Tag, field.Value, Array.Empty<Field>());
	}

	public static byte[] EncodeSelection(ChannelSelection selection)
	{
		byte[] array = Protocol.Ea(selection.Channel);
		byte[] array2 = Protocol.Ea(selection.Acceptance);
		uint channel = selection.Channel;
		byte role = selection.Role;
		byte[] array3 = Protocol.Ea(selection.Frequency);
		int num = 0;
		byte[] array4 = new byte[1 + array3.Length];
		array4[num] = role;
		num++;
		ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array3);
		readOnlySpan.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		byte[] array5 = Protocol.Tlv(channel, new ReadOnlySpan<byte>(array4));
		int num2 = 0;
		byte[] array6 = new byte[array.Length + array2.Length + array5.Length];
		ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array);
		readOnlySpan2.CopyTo(new Span<byte>(array6).Slice(num2, readOnlySpan2.Length));
		num2 += readOnlySpan2.Length;
		ReadOnlySpan<byte> readOnlySpan3 = new ReadOnlySpan<byte>(array2);
		readOnlySpan3.CopyTo(new Span<byte>(array6).Slice(num2, readOnlySpan3.Length));
		num2 += readOnlySpan3.Length;
		ReadOnlySpan<byte> readOnlySpan4 = new ReadOnlySpan<byte>(array5);
		readOnlySpan4.CopyTo(new Span<byte>(array6).Slice(num2, readOnlySpan4.Length));
		num2 += readOnlySpan4.Length;
		return array6;
	}

	public static ChannelSelection DecodeSelection(byte[] payload)
	{
		int offset = 0;
		uint num = Protocol.ReadEa(payload, ref offset);
		uint acceptance = Protocol.ReadEa(payload, ref offset);
		Field field = Protocol.ReadField(payload, ref offset);
		if (offset != payload.Length || field.Tag != num || field.Value.Length < 2)
		{
			throw new InvalidDataException("通道协商结果无效");
		}
		int offset2 = 1;
		uint frequency = Protocol.ReadEa(field.Value, ref offset2);
		if (offset2 != field.Value.Length)
		{
			throw new InvalidDataException("通道参数含多余数据");
		}
		return new ChannelSelection(num, field.Value[0], acceptance, frequency);
	}
}
