#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace NearbyShare;

internal static class SocketResource
{
	private static readonly UTF8Encoding Utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	public static byte[] EncodeRequest(SocketChannelInfo channel)
	{
		return DataNegotiation.PackResource(3u, EncodeInfo(channel));
	}

	public static byte[] EncodeResponse(SocketChannelReply reply)
	{
		byte[] array = Protocol.Ea(reply.Prefix1);
		byte[] array2 = Protocol.Ea(reply.Prefix2);
		byte[] array3 = EncodeInfo(reply.Channel);
		int num = 0;
		byte[] array4 = new byte[array.Length + array2.Length + array3.Length];
		ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array);
		readOnlySpan.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array2);
		readOnlySpan2.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan2.Length));
		num += readOnlySpan2.Length;
		ReadOnlySpan<byte> readOnlySpan3 = new ReadOnlySpan<byte>(array3);
		readOnlySpan3.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan3.Length));
		num += readOnlySpan3.Length;
		return DataNegotiation.PackResource(4u, array4);
	}

	public static byte[] EncodeTcpAcceptance(SocketChannelInfo request, ushort port)
	{
		if (request.Value3 != 1 || port == 0)
		{
			throw new InvalidDataException("TCP 接受参数无效");
		}
		ValidateTcpOptions(request);
		return EncodeResponse(new SocketChannelReply(0u, port, request with
		{
			Extension = null
		}));
	}

	public static void ValidateTcpOptions(SocketChannelInfo request)
	{
		if (request.Extension is SocketExtension.Parameters parameters && (parameters.Fields.Count != 1 || parameters.Fields[0].Tag != 1 || !((ReadOnlySpan<byte>)parameters.Fields[0].Value.AsSpan()).SequenceEqual((ReadOnlySpan<byte>)new byte[1] { 130 })))
		{
			throw new NotSupportedException("尚未验证此 TCP 通道选项");
		}
	}

	public static int ExtensionLength(SocketExtension? extension)
	{
		if ((object)extension != null)
		{
			if (!(extension is SocketExtension.Legacy legacy))
			{
				if (extension is SocketExtension.Parameters parameters)
				{
					return parameters.Fields.Sum((Field field) => Protocol.Tlv(field.Tag, field.Value).Length);
				}
				throw new InvalidDataException("未知套接字扩展类型");
			}
			return legacy.Data.Length;
		}
		return 0;
	}

	public static SocketChannelInfo ReadRequest(byte[] wire, Action<byte[]>? unsupportedMetadata = null)
	{
		ResourceMessage resourceMessage = DataNegotiation.ReadResource(wire);
		if (resourceMessage.Command != 3)
		{
			throw new InvalidDataException("不是套接字创建请求");
		}
		return DecodeInfo(resourceMessage.Body, 0, unsupportedMetadata);
	}

	public static SocketChannelReply ReadResponse(byte[] wire)
	{
		ResourceMessage resourceMessage = DataNegotiation.ReadResource(wire);
		if (resourceMessage.Command != 4)
		{
			throw new InvalidDataException("不是套接字创建响应");
		}
		int offset = 0;
		uint prefix = Protocol.ReadEa(resourceMessage.Body, ref offset);
		uint prefix2 = Protocol.ReadEa(resourceMessage.Body, ref offset);
		return new SocketChannelReply(prefix, prefix2, DecodeInfo(resourceMessage.Body, offset));
	}

	public static byte[] EncodeInfo(SocketChannelInfo channel)
	{
		byte[] bytes = Utf8.GetBytes(channel.Service);
		int num = bytes.Length;
		bool flag = ((num < 1 || num > 128) ? true : false);
		if (flag || channel.Service.Any(char.IsControl) || ExtensionLength(channel.Extension) > 4096)
		{
			throw new InvalidDataException("套接字创建参数无效");
		}
		List<byte> list = new List<byte>();
		list.AddRange(Protocol.Ea(channel.Value1));
		list.AddRange(Protocol.Ea(channel.Value2));
		list.AddRange(Protocol.Ea((uint)bytes.Length));
		list.AddRange(bytes);
		list.AddRange(Protocol.Ea(channel.Value3));
		byte[] array = list.ToArray();
		SocketExtension extension = channel.Extension;
		if ((object)extension != null)
		{
			if (!(extension is SocketExtension.Legacy legacy))
			{
				if (extension is SocketExtension.Parameters parameters)
				{
					List<byte> list2 = new List<byte>();
					list2.AddRange(array);
					list2.AddRange(parameters.Fields.SelectMany((Field field) => Protocol.Tlv(field.Tag, field.Value)));
					return list2.ToArray();
				}
				throw new InvalidDataException("未知套接字扩展类型");
			}
			byte[] array2 = array;
			byte[] array3 = Protocol.Ea((uint)legacy.Data.Length);
			byte[] data = legacy.Data;
			num = 0;
			byte[] array4 = new byte[array2.Length + array3.Length + data.Length];
			ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array2);
			readOnlySpan.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan.Length));
			num += readOnlySpan.Length;
			ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array3);
			readOnlySpan2.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan2.Length));
			num += readOnlySpan2.Length;
			ReadOnlySpan<byte> readOnlySpan3 = new ReadOnlySpan<byte>(data);
			readOnlySpan3.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan3.Length));
			num += readOnlySpan3.Length;
			return array4;
		}
		return array;
	}

	public static SocketChannelInfo DecodeInfo(byte[] body, int offset = 0, Action<byte[]>? unsupportedMetadata = null)
	{
		uint value = Protocol.ReadEa(body, ref offset);
		uint value2 = Protocol.ReadEa(body, ref offset);
		uint num = Protocol.ReadEa(body, ref offset);
		bool flag = ((num < 1 || num > 128) ? true : false);
		if (flag || num > body.Length - offset)
		{
			throw new InvalidDataException("套接字业务名称长度无效");
		}
		string text = Utf8.GetString(body, offset, (int)num);
		offset += (int)num;
		if (text.Any(char.IsControl))
		{
			throw new InvalidDataException("套接字业务名称无效");
		}
		uint value3 = Protocol.ReadEa(body, ref offset);
		SocketExtension extension = null;
		if (offset < body.Length)
		{
			try
			{
				int num2 = offset;
				uint num3 = Protocol.ReadEa(body, ref offset);
				if (num3 <= 4096 && num3 == body.Length - offset)
				{
					extension = new SocketExtension.Legacy(body[offset..]);
				}
				else
				{
					IReadOnlyList<Field> readOnlyList = Protocol.Fields(body[num2..]);
					int count = readOnlyList.Count;
					flag = ((count < 1 || count > 8) ? true : false);
					if (flag || readOnlyList.Select((Field field) => field.Tag).Distinct().Count() != readOnlyList.Count)
					{
						throw new InvalidDataException("套接字选项字段重复或过多");
					}
					extension = new SocketExtension.Parameters(readOnlyList);
				}
			}
			catch (Exception ex) when (((ex is InvalidDataException || ex is EndOfStreamException) ? 1 : 0) != 0)
			{
				if (text == "DTCP:Cmd" && body.Length == 15)
				{
					unsupportedMetadata?.Invoke(body.ToArray());
				}
				throw;
			}
		}
		return new SocketChannelInfo(value, value2, text, value3, extension);
	}
}
