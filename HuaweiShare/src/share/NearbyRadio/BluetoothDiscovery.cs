#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Storage.Streams;

namespace NearbyShare;

internal sealed class BluetoothDiscovery : IDisposable
{
	private BluetoothLEAdvertisementWatcher? watcher;

	public event Action<SharePeer>? PeerSeen;

	public event Action<string>? Status;

	internal static byte[] Bytes(IBuffer buffer)
	{
		using DataReader dataReader = DataReader.FromBuffer(buffer);
		byte[] array = new byte[buffer.Length];
		dataReader.ReadBytes(array);
		return array;
	}

	public void Start()
	{
		if (watcher != null)
		{
			return;
		}
		BluetoothLEAdvertisementWatcher bluetoothLEAdvertisementWatcher = new BluetoothLEAdvertisementWatcher
		{
			ScanningMode = BluetoothLEScanningMode.Passive
		};
		bluetoothLEAdvertisementWatcher.Received += Received;
		bluetoothLEAdvertisementWatcher.Stopped += delegate(BluetoothLEAdvertisementWatcher _, BluetoothLEAdvertisementWatcherStoppedEventArgs args)
		{
			this.Status?.Invoke($"蓝牙扫描停止：{args.Error}");
		};
		watcher = bluetoothLEAdvertisementWatcher;
		try
		{
			bluetoothLEAdvertisementWatcher.Start();
			this.Status?.Invoke("正在监听华为/荣耀分享广播");
		}
		catch
		{
			watcher = null;
			bluetoothLEAdvertisementWatcher.Received -= Received;
			throw;
		}
	}

	private void Received(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
	{
		foreach (BluetoothLEManufacturerData manufacturerDatum in args.Advertisement.ManufacturerData)
		{
			if (manufacturerDatum.CompanyId == 637)
			{
				Publish("Manufacturer", Bytes(manufacturerDatum.Data));
			}
		}
		foreach (BluetoothLEAdvertisementDataSection dataSection in args.Advertisement.DataSections)
		{
			if (dataSection.DataType == 22)
			{
				byte[] array = Bytes(dataSection.Data);
				if (array.Length >= 3 && array[0] == 53 && array[1] == 254)
				{
					Publish("ServiceData", array[2..]);
				}
			}
		}
		void Publish(string carrier, byte[] payload)
		{
			try
			{
				this.PeerSeen?.Invoke(DiscoveryCodec.Parse(args.BluetoothAddress, args.BluetoothAddressType.ToString(), args.RawSignalStrengthInDBm, args.Timestamp, carrier, payload));
			}
			catch (InvalidDataException ex)
			{
				this.Status?.Invoke(ex.Message);
			}
		}
	}

	public static async Task<object> ProbeAsync()
	{
		BluetoothAdapter adapter = await BluetoothAdapter.GetDefaultAsync();
		if (adapter == null)
		{
			return new
			{
				available = false
			};
		}
		return new
		{
			available = true,
			radio = (await adapter.GetRadioAsync()).State.ToString(),
			IsLowEnergySupported = adapter.IsLowEnergySupported,
			IsCentralRoleSupported = adapter.IsCentralRoleSupported,
			IsPeripheralRoleSupported = adapter.IsPeripheralRoleSupported
		};
	}

	public static async Task<object> ScanAsync(int seconds)
	{
		if (seconds < 1 || seconds > 120)
		{
			throw new ArgumentOutOfRangeException("seconds");
		}
		Dictionary<ulong, SharePeer> peers = new Dictionary<ulong, SharePeer>();
		List<string> statuses = new List<string>();
		object gate = new object();
		using BluetoothDiscovery discovery = new BluetoothDiscovery();
		discovery.PeerSeen += delegate(SharePeer peer)
		{
			lock (gate)
			{
				if (peers.TryGetValue(peer.Address, out SharePeer value))
				{
					peer = peer with
					{
						Name = (peer.Name ?? value.Name),
						PublicHash = (peer.PublicHash ?? value.PublicHash)
					};
				}
				peers[peer.Address] = peer;
			}
		};
		discovery.Status += delegate(string status)
		{
			lock (gate)
			{
				statuses.Add(status);
			}
		};
		discovery.Start();
		await Task.Delay(TimeSpan.FromSeconds(seconds));
		discovery.Dispose();
		lock (gate)
		{
			return new
			{
				seconds = seconds,
				peers = peers.Values.Select((SharePeer p) => new
				{
					address = p.Address.ToString("X12"),
					AddressType = p.AddressType,
					Rssi = p.Rssi,
					Seen = p.Seen,
					Carrier = p.Carrier,
					Kind = p.Kind,
					Name = p.Name,
					publicHashLength = p.PublicHash?.Length,
					PayloadLength = p.PayloadLength,
					Layout = p.Layout
				}).ToArray(),
				statuses = statuses.ToArray()
			};
		}
	}

	public void Dispose()
	{
		BluetoothLEAdvertisementWatcher bluetoothLEAdvertisementWatcher = watcher;
		watcher = null;
		if (bluetoothLEAdvertisementWatcher != null)
		{
			bluetoothLEAdvertisementWatcher.Received -= Received;
			bluetoothLEAdvertisementWatcher.Stop();
		}
	}
}
