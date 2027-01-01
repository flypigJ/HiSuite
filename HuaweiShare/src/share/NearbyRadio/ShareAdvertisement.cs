#nullable disable warnings
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;

namespace NearbyShare;

internal sealed class ShareAdvertisement : IDisposable
{
	private readonly BluetoothLEAdvertisementPublisher publisher = new BluetoothLEAdvertisementPublisher();

	private bool started;

	public string AdvertisementStatus => publisher.Status.ToString();

	public event Action<string>? Status;

	public static byte[] SecurePayload(byte[] spki, byte kind = 30)
	{
		if ((uint)(kind - 30) > 1u)
		{
			throw new ArgumentOutOfRangeException("kind");
		}
		byte b = kind;
		byte b2 = 244;
		byte[] array = ShareCrypto.PublicHash(spki);
		int num = 0;
		byte[] array2 = new byte[2 + array.Length];
		array2[num] = b;
		num++;
		array2[num] = b2;
		num++;
		ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array);
		readOnlySpan.CopyTo(new Span<byte>(array2).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		return array2;
	}

	public static byte[] DiscoveryPayload(byte[] mac)
	{
		if (mac.Length != 6)
		{
			throw new ArgumentException("需要六字节蓝牙地址");
		}
		byte[] second = new byte[6] { 150, 46, 17, 95, 72, 58 };
		List<byte> list = new List<byte>();
		list.Add(14);
		list.Add(83);
		list.Add(137);
		list.Add(1);
		list.Add(0);
		list.Add(1);
		list.Add(1);
		list.Add(0);
		list.Add(1);
		list.Add(6);
		list.AddRange(mac.Zip(second, (byte a, byte b) => (byte)(a ^ b)));
		return list.ToArray();
	}

	public static byte[] ScanResponsePayload(string name)
	{
		byte[] bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetBytes(name);
		int num = bytes.Length;
		bool flag = ((num < 1 || num > 15) ? true : false);
		if (flag || name.Any(char.IsControl))
		{
			throw new ArgumentException("分享名称过长或无效");
		}
		byte b = 15;
		byte b2 = (byte)(0x60 | bytes.Length);
		byte[] array = bytes;
		num = 0;
		byte[] array2 = new byte[2 + array.Length];
		array2[num] = b;
		num++;
		array2[num] = b2;
		num++;
		ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array);
		readOnlySpan.CopyTo(new Span<byte>(array2).Slice(num, readOnlySpan.Length));
		num += readOnlySpan.Length;
		return array2;
	}

	public ShareAdvertisement(byte[] payload, ushort companyId = 637, string? samePacketName = null)
	{
		int num = payload.Length;
		if ((num < 1 || num > 27) ? true : false)
		{
			throw new ArgumentException("厂家广播超过传统蓝牙广播预算");
		}
		publisher.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(companyId, GattTransport.Buffer(payload)));
		if (samePacketName != null)
		{
			byte b = 53;
			byte b2 = 254;
			byte[] array = ScanResponsePayload(samePacketName);
			num = 0;
			byte[] array2 = new byte[2 + array.Length];
			array2[num] = b;
			num++;
			array2[num] = b2;
			num++;
			ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array);
			readOnlySpan.CopyTo(new Span<byte>(array2).Slice(num, readOnlySpan.Length));
			num += readOnlySpan.Length;
			byte[] array3 = array2;
			if (payload.Length + 4 + array3.Length + 2 + 3 > 31)
			{
				throw new ArgumentException("同包广播超过传统广播预算");
			}
			publisher.Advertisement.DataSections.Add(new BluetoothLEAdvertisementDataSection(22, GattTransport.Buffer(array3)));
		}
		publisher.StatusChanged += Changed;
	}

	private void Changed(BluetoothLEAdvertisementPublisher sender, BluetoothLEAdvertisementPublisherStatusChangedEventArgs args)
	{
		this.Status?.Invoke($"厂家广播：{args.Status} / {args.Error}");
	}

	public void Start()
	{
		publisher.Start();
		started = true;
	}

	public void Dispose()
	{
		publisher.StatusChanged -= Changed;
		if (started)
		{
			publisher.Stop();
			started = false;
		}
	}

	public static async Task<object> ProbeAsync(string mode, int seconds = 5)
	{
		if ((seconds < 1 || seconds > 60) ? true : false)
		{
			throw new ArgumentOutOfRangeException("seconds");
		}
		bool flag;
		switch (mode)
		{
		case "ordinary":
		case "secure1f":
		case "generic":
		case "share":
		case "ordinary-name":
		case "paired":
		case "local-name":
		case "local-extended":
			flag = true;
			break;
		default:
			flag = false;
			break;
		}
		if (!flag)
		{
			throw new ArgumentException("无效的厂家广播诊断模式");
		}
		using RSA rsa = RSA.Create(2048);
		byte[] array = RandomNumberGenerator.GetBytes(6);
		array[0] = (byte)((array[0] | 2) & 0xFE);
		if (mode.StartsWith("local-", StringComparison.Ordinal))
		{
			BluetoothAdapter adapter = (await BluetoothAdapter.GetDefaultAsync()) ?? throw new InvalidOperationException("没有蓝牙适配器");
			array = (from i in Enumerable.Range(0, 6)
				select (byte)(adapter.BluetoothAddress >> 8 * (5 - i))).ToArray();
		}
		byte[] array2;
		switch (mode)
		{
		case "generic":
			array2 = new byte[4] { 1, 2, 3, 4 };
			break;
		case "ordinary":
		case "paired":
			array2 = DiscoveryPayload(array);
			break;
		case "ordinary-name":
		case "local-name":
		case "local-extended":
		{
			byte[] array3 = DiscoveryPayload(array);
			int num = 0;
			byte[] array4 = new byte[2 + array3.Length];
			ReadOnlySpan<byte> readOnlySpan = new ReadOnlySpan<byte>(array3);
			readOnlySpan.CopyTo(new Span<byte>(array4).Slice(num, readOnlySpan.Length));
			num += readOnlySpan.Length;
			array4[num] = 97;
			num++;
			array4[num] = 80;
			array2 = array4;
			break;
		}
		case "secure1f":
			array2 = SecurePayload(rsa.ExportSubjectPublicKeyInfo(), 31);
			break;
		default:
			array2 = SecurePayload(rsa.ExportSubjectPublicKeyInfo(), 30);
			break;
		}
		byte[] payload = array2;
		using ShareAdvertisement advertisement = new ShareAdvertisement(payload, (ushort)((mode == "share") ? 637 : 65534));
		if (mode != "generic")
		{
			advertisement.publisher.Advertisement.ManufacturerData.Clear();
			advertisement.publisher.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(637, GattTransport.Buffer(payload)));
			if (mode == "paired")
			{
				advertisement.publisher.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(637, GattTransport.Buffer(ScanResponsePayload("P"))));
			}
			if (mode == "local-extended")
			{
				advertisement.publisher.UseExtendedAdvertisement = true;
				advertisement.publisher.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(637, GattTransport.Buffer(SecurePayload(rsa.ExportSubjectPublicKeyInfo(), 30))));
			}
		}
		object gate = new object();
		List<string> events = new List<string>();
		advertisement.Status += delegate(string s)
		{
			lock (gate)
			{
				events.Add(s);
			}
		};
		advertisement.Start();
		await Task.Delay(TimeSpan.FromSeconds(seconds));
		lock (gate)
		{
			return new
			{
				mode = mode,
				status = advertisement.AdvertisementStatus,
				payloadLength = payload.Length,
				events = events.ToArray(),
				seconds = seconds,
				usesLocalAdapter = mode.StartsWith("local-", StringComparison.Ordinal),
				scope = "Bounded manufacturer-only diagnostic; no device address is logged; phone discovery unverified"
			};
		}
	}
}
