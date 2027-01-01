#nullable disable warnings
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NearbyShare;

internal static class P2pCodec
{
	private static readonly UTF8Encoding Utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	private static void Require(bool condition)
	{
		if (!condition)
		{
			throw new InvalidDataException("无线建链参数无效");
		}
	}

	private static void Text(string text, int maximum)
	{
		Require(text.Length > 0 && Utf8.GetByteCount(text) <= maximum && !text.Contains("##") && !text.Any((char c) => char.IsControl(c)));
	}

	private static void Validate(P2pConfiguration config)
	{
		Require(config.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(config.Address) && config.Port != 0);
		Text(config.Ssid, 32);
		Text(config.Passphrase, 63);
		Require(config.Passphrase.Length >= 8);
		Require(Regex.IsMatch(config.Mac, "\\A[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\\z"));
		int condition;
		if (config.Frequency != 0)
		{
			int frequency = config.Frequency;
			condition = ((frequency >= 2400 && frequency <= 7125) ? 1 : 0);
		}
		else
		{
			condition = 1;
		}
		Require((byte)condition != 0);
	}

	public static string Configuration(P2pConfiguration config)
	{
		Validate(config);
		string text = $"{config.Ssid}\n{config.Mac}\n{config.Passphrase}\n{config.Frequency.ToString(CultureInfo.InvariantCulture)}";
		if (config.HonorExtension)
		{
			text += "\n1";
		}
		return $"{config.Address}##{text}##version:3##{config.Port.ToString(CultureInfo.InvariantCulture)}" + (config.HonorExtension ? "##0" : "");
	}

	public static P2pConfiguration ParseConfiguration(string text)
	{
		Require(Utf8.GetByteCount(text) <= 1024);
		string[] array = text.Split("##");
		int result = array.Length;
		bool flag = (uint)(result - 4) <= 1u;
		Require(flag && array[2] == "version:3");
		bool flag2 = array.Length == 5;
		Require(!flag2 || array[4] == "0");
		string[] array2 = array[1].Split('\n');
		Require(array2.Length == (flag2 ? 5 : 4));
		Require(!flag2 || array2[4] == "1");
		Require(IPAddress.TryParse(array[0], out IPAddress address) && int.TryParse(array2[3], NumberStyles.None, CultureInfo.InvariantCulture, out result) && ushort.TryParse(array[3], NumberStyles.None, CultureInfo.InvariantCulture, out var _));
		P2pConfiguration p2pConfiguration = new P2pConfiguration(address, array2[0], array2[1], array2[2], int.Parse(array2[3], CultureInfo.InvariantCulture), ushort.Parse(array[3], CultureInfo.InvariantCulture), flag2);
		Validate(p2pConfiguration);
		return p2pConfiguration;
	}

	public static byte[] Encode(P2pCommand command, string payload)
	{
		Require(Enum.IsDefined(command));
		return Protocol.Tlv((uint)command, Utf8.GetBytes(payload));
	}

	public static (P2pCommand Command, string Payload) Decode(byte[] data)
	{
		IReadOnlyList<Field> readOnlyList = Protocol.Fields(data);
		Require(readOnlyList.Count == 1 && Enum.IsDefined((P2pCommand)readOnlyList[0].Tag));
		return (Command: (P2pCommand)readOnlyList[0].Tag, Payload: Utf8.GetString(readOnlyList[0].Value));
	}
}
