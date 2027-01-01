#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;

namespace NearbyShare;

internal static class WifiAbility
{
	public static WifiAbilitySummary ReadPublic(ReadOnlySpan<byte> bytes)
	{
		if (bytes.Length > 4096)
		{
			throw new InvalidDataException("无线能力字段过长");
		}
		int offset = 0;
		int num = 0;
		uint? role = null;
		uint? systemType = null;
		uint? apFrequency = null;
		uint? sapFrequency = null;
		bool[] array = new bool[8];
		List<WifiAbilityField> list = new List<WifiAbilityField>();
		bool flag = false;
		while (offset < bytes.Length)
		{
			if (++num > 128)
			{
				throw new InvalidDataException("无线能力字段过多");
			}
			uint num2 = Protocol.ReadEa(bytes, ref offset);
			bool flag2;
			switch (num2)
			{
			case 13u:
				if (flag || bytes.Length - offset < 14)
				{
					throw new InvalidDataException("华为无线设备信息重复或截断");
				}
				offset += 14;
				flag = true;
				continue;
			case 1u:
			case 2u:
			case 3u:
			case 4u:
			case 7u:
			case 9u:
			case 113u:
			case 116u:
			case 117u:
			case 118u:
				flag2 = true;
				break;
			default:
				flag2 = false;
				break;
			}
			bool flag3 = flag2;
			uint num3 = 0u;
			int num4 = 0;
			byte b;
			do
			{
				if (offset == bytes.Length)
				{
					throw new EndOfStreamException("无线能力整数被截断");
				}
				b = bytes[offset++];
				num4++;
				if (num4 > 10 || (num4 == 10 && (b & 0x7F) > 1))
				{
					throw new InvalidDataException("无线能力整数溢出");
				}
				if (flag3)
				{
					if (num4 > 5 || (num4 == 5 && (b & 0x7F) > 15))
					{
						throw new InvalidDataException("无线能力数值溢出");
					}
					num3 |= (uint)((b & 0x7F) << (num4 - 1) * 7);
				}
			}
			while ((b & 0x80) == 0);
			if (!flag3)
			{
				list.Add(new WifiAbilityField(num2, num4));
				continue;
			}
			switch (num2)
			{
			case 1u:
			case 2u:
			case 3u:
			case 4u:
				array[num2 - 1] |= num3 == 1;
				break;
			case 7u:
				apFrequency = num3;
				break;
			case 9u:
				role = num3;
				break;
			case 113u:
				systemType = num3;
				break;
			case 116u:
				array[4] |= (num3 & 1) != 0;
				array[5] |= (num3 & 2) != 0;
				array[7] |= (num3 & 0x40) != 0;
				break;
			case 117u:
				array[6] = num3 == 1;
				break;
			case 118u:
				sapFrequency = num3;
				break;
			}
		}
		return new WifiAbilitySummary(role, systemType, apFrequency, sapFrequency, array, list, flag);
	}
}
