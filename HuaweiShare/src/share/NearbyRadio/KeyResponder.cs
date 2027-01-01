#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NearbyShare;

internal sealed class KeyResponder : IDisposable
{
	private readonly RSA localRsa;

	private readonly byte[]? expectedPeerHash;

	private readonly byte[] localMac;

	private readonly byte[] localSummary;

	private byte[]? peerPublic;

	private byte[]? sessionKey;

	private bool macReplyObserved;

	public KeyExchangeStage Stage { get; private set; }

	public IReadOnlyList<(uint Tag, int Length)> UnknownInitialFields { get; private set; } = Array.Empty<(uint, int)>();

	public bool PeerKeyBoundToDiscovery { get; private set; }

	public bool TcpKeyConfirmedByApplication { get; private set; }

	public byte[]? PeerPublicHash
	{
		get
		{
			if (peerPublic != null)
			{
				return ShareCrypto.PublicHash(peerPublic);
			}
			return null;
		}
	}

	public KeyResponder(RSA localRsa, byte[] localBluetoothMac, byte[]? expectedPeerPublicHash = null)
	{
		if (localBluetoothMac.Length != 6 || (expectedPeerPublicHash != null && expectedPeerPublicHash.Length != 20))
		{
			throw new ArgumentException("无效的发现绑定参数");
		}
		this.localRsa = localRsa;
		localMac = localBluetoothMac.ToArray();
		expectedPeerHash = expectedPeerPublicHash?.ToArray();
		byte[] second = new byte[6] { 150, 46, 17, 95, 72, 58 };
		localSummary = Encoding.ASCII.GetBytes(Convert.ToHexString(localMac.Zip(second, (byte a, byte b) => (byte)(a ^ b)).ToArray()).ToLowerInvariant());
	}

	private static Field Single(IReadOnlyList<Field> fields, uint tag)
	{
		Field[] array = fields.Where((Field f) => f.Tag == tag).ToArray();
		if (array.Length != 1)
		{
			throw new InvalidDataException($"控制标签 {tag} 缺失或重复");
		}
		return array[0];
	}

	private static byte[] Join(params byte[][] fields)
	{
		return fields.SelectMany((byte[] f) => f).ToArray();
	}

	private static void Require(bool condition, string reason = "握手顺序或参数无效")
	{
		if (!condition)
		{
			throw new InvalidDataException(reason);
		}
	}

	public IReadOnlyList<byte[]> Handle(Frame frame)
	{
		KeyExchangeStage stage = Stage;
		if ((uint)(stage - 6) <= 1u)
		{
			throw new InvalidOperationException("会话已关闭");
		}
		byte[] array = null;
		try
		{
			Require(frame.Type == 0, "控制握手的消息类型无效");
			bool condition;
			if (Stage == KeyExchangeStage.Initial)
			{
				uint flag = frame.Flag;
				bool flag2 = flag <= 1;
				condition = flag2;
			}
			else
			{
				uint flag = frame.Flag;
				bool flag2 = flag - 1 <= 1;
				condition = flag2;
			}
			Require(condition, "控制握手的加密标志与阶段不一致");
			array = Protocol.Decrypt(frame, sessionKey);
			IReadOnlyList<Field> readOnlyList = Protocol.Fields(array);
			Require(readOnlyList.Count > 0);
			int condition2;
			byte[] item;
			switch (Stage)
			{
			case KeyExchangeStage.Initial:
			{
				Field field4 = Single(readOnlyList, 1u);
				Field field5 = Single(readOnlyList, 3u);
				Field field6 = Single(readOnlyList, 5u);
				Require(field4.Value.Length == 1, "首包版本字段长度无效");
				Require(field4.Value[0] >= 3, "首包版本低于当前支持范围");
				int num = field5.Value.Length;
				Require(num > 0 && num <= 128, "首包设备摘要长度无效");
				Require(field6.Value.Length == 1, "首包加密模式字段长度无效");
				UnknownInitialFields = (from f in readOnlyList.Where(delegate(Field f)
					{
						bool flag3;
						switch (f.Tag)
						{
						case 1u:
						case 3u:
						case 5u:
							flag3 = true;
							break;
						default:
							flag3 = false;
							break;
						}
						return !flag3;
					})
					select (Tag: f.Tag, Length: f.Value.Length)).ToArray();
				Require(!readOnlyList.Any(delegate(Field f)
				{
					uint tag = f.Tag;
					return tag >= 240 && tag <= 249;
				}));
				byte[][] obj = new byte[3][]
				{
					Protocol.Tlv(2u, new byte[1] { 4 }),
					Protocol.Tlv(4u, localSummary),
					null
				};
				byte reference = (byte)((field6.Value[0] != 0) ? 2 : 0);
				obj[2] = Protocol.Tlv(6u, new ReadOnlySpan<byte>(in reference));
				byte[] item3 = Protocol.Pack(0u, 1u, Join(obj));
				Stage = KeyExchangeStage.VersionChecked;
				return new byte[][] { item3 };
			}
			case KeyExchangeStage.VersionChecked:
			{
				Field field2 = Single(readOnlyList, 11u);
				if (readOnlyList.Count == 1)
				{
					int num = field2.Value.Length;
					if (num > 0 && num <= 16)
					{
						condition2 = (((ReadOnlySpan<byte>)field2.Value).Contains((byte)4) ? 1 : 0);
						goto IL_028d;
					}
				}
				condition2 = 0;
				goto IL_028d;
			}
			case KeyExchangeStage.VersionsSelected:
			{
				Field field3 = Single(readOnlyList, 9u);
				Require(readOnlyList.Count == 1);
				using (RSA rSA = RSA.Create())
				{
					rSA.ImportSubjectPublicKeyInfo(field3.Value, out var bytesRead);
					Require(bytesRead == field3.Value.Length && rSA.KeySize == 2048);
				}
				if (expectedPeerHash != null)
				{
					ShareCrypto.VerifyPublicHash(field3.Value, expectedPeerHash);
					PeerKeyBoundToDiscovery = true;
				}
				byte[] item2 = Protocol.Pack(0u, 1u, Protocol.Tlv(10u, localRsa.ExportSubjectPublicKeyInfo()));
				peerPublic = field3.Value.ToArray();
				Stage = KeyExchangeStage.PublicKeyBound;
				return new byte[][] { item2 };
			}
			case KeyExchangeStage.PublicKeyBound:
			{
				Field field7 = Single(readOnlyList, 13u);
				Require(readOnlyList.Count == 1 && peerPublic != null);
				byte[] array2 = ShareCrypto.RsaDecrypt(localRsa, field7.Value);
				byte[] array3 = RandomNumberGenerator.GetBytes(32);
				try
				{
					Require(array2.Length == 16);
					byte[] array4 = array3;
					byte[] array5 = array2;
					int num = 0;
					byte[] array6 = new byte[array4.Length + array5.Length];
					ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array4);
					readOnlySpan.CopyTo(new Span<byte>(array6).Slice(num, readOnlySpan.Length));
					num += readOnlySpan.Length;
					ReadOnlySpan<byte> readOnlySpan2 = new ReadOnlySpan<byte>(array5);
					readOnlySpan2.CopyTo(new Span<byte>(array6).Slice(num, readOnlySpan2.Length));
					num += readOnlySpan2.Length;
					byte[] array7 = array6;
					byte[] array8;
					try
					{
						array8 = ShareCrypto.RsaEncrypt(peerPublic, array7);
					}
					finally
					{
						CryptographicOperations.ZeroMemory(array7);
					}
					byte[] array9 = Protocol.Pack(0u, 1u, Protocol.Tlv(14u, array8));
					string s = string.Join(':', localMac.Select((byte b) => b.ToString("X2")));
					byte[] array10 = Protocol.Pack(0u, 2u, Protocol.Tlv(7u, Encoding.ASCII.GetBytes(s)), array3);
					sessionKey = array3;
					array3 = Array.Empty<byte>();
					Stage = KeyExchangeStage.KeyExchanged;
					return new byte[2][] { array9, array10 };
				}
				finally
				{
					CryptographicOperations.ZeroMemory(array2);
					CryptographicOperations.ZeroMemory(array3);
				}
			}
			case KeyExchangeStage.ReadyForChannelNegotiation:
				if (!TcpKeyConfirmedByApplication || macReplyObserved)
				{
					break;
				}
				goto case KeyExchangeStage.KeyExchanged;
			case KeyExchangeStage.KeyExchanged:
				{
					Field field = Single(readOnlyList, 8u);
					Require(readOnlyList.Count == 1 && field.Value.Length == 17);
					Require(Regex.IsMatch(Encoding.ASCII.GetString(field.Value), "\\A[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\\z"));
					macReplyObserved = true;
					Stage = KeyExchangeStage.ReadyForChannelNegotiation;
					return Array.Empty<byte[]>();
				}
				IL_028d:
				Require((byte)condition2 != 0);
				item = Protocol.Pack(0u, 1u, Protocol.Tlv(12u, new byte[4] { 1, 2, 3, 4 }));
				Stage = KeyExchangeStage.VersionsSelected;
				return new byte[][] { item };
			}
			throw new InvalidDataException("此阶段不接受新的控制握手");
		}
		catch
		{
			Fail();
			throw;
		}
		finally
		{
			if (array != null)
			{
				CryptographicOperations.ZeroMemory(array);
			}
		}
	}

	public byte[] DecryptChannel(Frame frame)
	{
		bool flag = Stage == KeyExchangeStage.ReadyForChannelNegotiation && frame.Flag == 2;
		if (flag)
		{
			uint type = frame.Type;
			bool flag2 = ((type == 4 || type == 33) ? true : false);
			flag = flag2;
		}
		Require(flag);
		return Protocol.Decrypt(frame, sessionKey);
	}

	public byte[] DecryptTcpChannel(Frame frame, Action<byte[]>? unsupportedSocketObserver = null)
	{
		byte[] array = null;
		try
		{
			Require(expectedPeerHash != null && PeerKeyBoundToDiscovery, "TCP 公钥尚未绑定蓝牙对端");
			KeyExchangeStage stage = Stage;
			bool condition = (uint)(stage - 4) <= 1u;
			Require(condition);
			condition = frame.Flag == 2;
			if (condition)
			{
				uint type = frame.Type;
				bool flag = ((type == 4 || type == 33) ? true : false);
				condition = flag;
			}
			Require(condition);
			array = Protocol.Decrypt(frame, sessionKey);
			if (Stage == KeyExchangeStage.KeyExchanged)
			{
				Require(frame.Type == 4, "TCP 首个确认消息不是应用通道请求");
				SocketChannelInfo socketChannelInfo = SocketResource.ReadRequest(array, unsupportedSocketObserver);
				string service = socketChannelInfo.Service;
				condition = ((service == "DTCP:Cmd" || service == "DTCP:Data") ? true : false);
				Require(condition && socketChannelInfo.Value3 == 1, "TCP 首个确认消息不是已支持的 DTCP 套接字请求");
				SocketResource.ValidateTcpOptions(socketChannelInfo);
				Stage = KeyExchangeStage.ReadyForChannelNegotiation;
				TcpKeyConfirmedByApplication = true;
			}
			return array;
		}
		catch
		{
			if (array != null)
			{
				CryptographicOperations.ZeroMemory(array);
			}
			Fail();
			throw;
		}
	}

	public byte[] PackChannel(uint type, byte[] payload)
	{
		bool flag = Stage == KeyExchangeStage.ReadyForChannelNegotiation;
		if (flag)
		{
			bool flag2 = ((type == 4 || type == 33) ? true : false);
			flag = flag2;
		}
		Require(flag);
		return Protocol.Pack(type, 2u, payload, sessionKey);
	}

	private void Fail()
	{
		Stage = KeyExchangeStage.Failed;
		if (sessionKey != null)
		{
			CryptographicOperations.ZeroMemory(sessionKey);
			sessionKey = null;
		}
	}

	public void Dispose()
	{
		Fail();
		Stage = KeyExchangeStage.Closed;
		peerPublic = null;
	}
}
