#nullable disable warnings
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Foundation;
using Windows.Storage.Streams;

namespace NearbyShare;

internal sealed class GattTransport : IDisposable, IAsyncDisposable
{
	private GattServiceProvider? provider;

	private bool advertising;

	private readonly Dictionary<Guid, GattLocalCharacteristic> characteristics = new Dictionary<Guid, GattLocalCharacteristic>();

	private readonly ConcurrentDictionary<string, GattConnection> connections = new ConcurrentDictionary<string, GattConnection>();

	private readonly AsyncCallbackLifetime callbacks = new AsyncCallbackLifetime();

	private readonly object lifetimeGate = new object();

	private readonly CancellationTokenSource shutdownCancellation = new CancellationTokenSource();

	private Task? shutdown;

	public string AdvertisementStatus => provider?.AdvertisementStatus.ToString() ?? "Stopped";

	public Func<GattConnection, Frame, Task>? FrameReceived { get; set; }

	public event Action<string>? Status;

	public event Action<GattConnection>? Disconnected;

	public static Guid Characteristic(ushort number)
	{
		return new Guid($"0000{number:X4}-0000-1000-8000-00805F9B34FB");
	}

	internal static IBuffer Buffer(byte[] data)
	{
		using DataWriter dataWriter = new DataWriter();
		dataWriter.WriteBytes(data);
		return dataWriter.DetachBuffer();
	}

	public async Task CreateAsync(Guid? serviceUuid = null)
	{
		if (provider != null)
		{
			throw new InvalidOperationException("服务已创建");
		}
		GattServiceProviderResult gattServiceProviderResult = await GattServiceProvider.CreateAsync(serviceUuid ?? DiscoveryCodec.ServiceUuid);
		if (gattServiceProviderResult.Error != BluetoothError.Success || gattServiceProviderResult.ServiceProvider == null)
		{
			throw new IOException($"创建分享 GATT 服务失败：{gattServiceProviderResult.Error}");
		}
		provider = gattServiceProviderResult.ServiceProvider;
		provider.AdvertisementStatusChanged += delegate(GattServiceProvider _, GattServiceProviderAdvertisementStatusChangedEventArgs args)
		{
			this.Status?.Invoke($"GATT 广播：{args.Status} / {args.Error}");
		};
		(ushort Number, int Properties)[] array = new(ushort, int)[4]
		{
			(10752, 14),
			(10753, 58),
			(10754, 12),
			(10755, 58)
		};
		for (int num = 0; num < array.Length; num++)
		{
			(ushort Number, int Properties) definition = array[num];
			GattLocalCharacteristicParameters parameters = new GattLocalCharacteristicParameters
			{
				CharacteristicProperties = (GattCharacteristicProperties)definition.Properties,
				ReadProtectionLevel = GattProtectionLevel.Plain,
				WriteProtectionLevel = GattProtectionLevel.Plain
			};
			GattLocalCharacteristicResult gattLocalCharacteristicResult = await provider.Service.CreateCharacteristicAsync(Characteristic(definition.Number), parameters);
			if (gattLocalCharacteristicResult.Error != BluetoothError.Success || gattLocalCharacteristicResult.Characteristic == null)
			{
				throw new IOException($"创建特征 {definition.Number:X4} 失败：{gattLocalCharacteristicResult.Error}");
			}
			GattLocalCharacteristic characteristic = gattLocalCharacteristicResult.Characteristic;
			characteristics.Add(characteristic.Uuid, characteristic);
			characteristic.WriteRequested += Write;
			if ((characteristic.CharacteristicProperties & GattCharacteristicProperties.Read) != GattCharacteristicProperties.None)
			{
				characteristic.ReadRequested += Read;
			}
		}
	}

	private async void Read(GattLocalCharacteristic sender, GattReadRequestedEventArgs args)
	{
		using IDisposable activity = callbacks.TryEnter();
		if (activity == null)
		{
			return;
		}
		Deferral deferral = args.GetDeferral();
		try
		{
			(await args.GetRequestAsync())?.RespondWithProtocolError(2);
		}
		catch (Exception ex)
		{
			this.Status?.Invoke("GATT 读取请求失败：" + ex.Message);
		}
		finally
		{
			deferral.Complete();
		}
	}

	private async void Write(GattLocalCharacteristic sender, GattWriteRequestedEventArgs args)
	{
		using IDisposable activity = callbacks.TryEnter();
		if (activity == null)
		{
			return;
		}
		Deferral deferral = args.GetDeferral();
		GattWriteRequest request = null;
		GattConnection currentConnection = null;
		try
		{
			request = await args.GetRequestAsync();
			if (request == null)
			{
				return;
			}
			if (request.Offset != 0)
			{
				if (request.Option == GattWriteOption.WriteWithResponse)
				{
					request.RespondWithProtocolError(7);
				}
				return;
			}
			if (sender.Uuid != Characteristic(10752) && sender.Uuid != Characteristic(10754))
			{
				if (request.Option == GattWriteOption.WriteWithResponse)
				{
					request.RespondWithProtocolError(3);
				}
				return;
			}
			GattConnection connection;
			lock (lifetimeGate)
			{
				if (shutdown != null)
				{
					throw new IOException("蓝牙服务正在关闭");
				}
				if (!connections.TryGetValue(args.Session.DeviceId.Id, out connection))
				{
					if (connections.Count >= 8)
					{
						throw new IOException("连接数达到限制");
					}
					GattConnection captured;
					connection = (captured = new GattConnection(args.Session, sender.Uuid));
					connection.StatusHandler = delegate(GattSession _, GattSessionStatusChangedEventArgs eventArgs)
					{
						if (eventArgs.Status == GattSessionStatus.Closed)
						{
							ConnectionClosed(captured);
						}
					};
					args.Session.SessionStatusChanged += connection.StatusHandler;
					connections[connection.Id] = connection;
				}
			}
			currentConnection = connection;
			await connection.Gate.WaitAsync();
			try
			{
				if (connection.Closed)
				{
					throw new IOException("蓝牙会话已关闭");
				}
				connection.WriteUuid = sender.Uuid;
				IReadOnlyList<Frame> readOnlyList = connection.Stream.Feed(BluetoothDiscovery.Bytes(request.Value));
				if (request.Option == GattWriteOption.WriteWithResponse)
				{
					request.Respond();
				}
				request = null;
				foreach (Frame item in readOnlyList)
				{
					if (FrameReceived != null)
					{
						await FrameReceived(connection, item);
					}
				}
			}
			finally
			{
				connection.Gate.Release();
			}
		}
		catch (Exception ex)
		{
			GattWriteRequest gattWriteRequest = request;
			if ((object)gattWriteRequest != null && gattWriteRequest.Option == GattWriteOption.WriteWithResponse)
			{
				try
				{
					request.RespondWithProtocolError(14);
				}
				catch
				{
				}
			}
			this.Status?.Invoke("GATT 写入失败：" + ex.Message);
			if (currentConnection != null && connections.TryRemove(new KeyValuePair<string, GattConnection>(currentConnection.Id, currentConnection)))
			{
				currentConnection.Dispose();
				this.Disconnected?.Invoke(currentConnection);
			}
		}
		finally
		{
			deferral.Complete();
		}
	}

	private async void ConnectionClosed(GattConnection connection)
	{
		using IDisposable activity = callbacks.TryEnter();
		if (activity == null)
		{
			return;
		}
		try
		{
			await connection.Gate.WaitAsync();
			try
			{
				if (connections.TryRemove(new KeyValuePair<string, GattConnection>(connection.Id, connection)))
				{
					connection.Dispose();
					this.Disconnected?.Invoke(connection);
				}
			}
			finally
			{
				connection.Gate.Release();
			}
		}
		catch (Exception ex)
		{
			this.Status?.Invoke("蓝牙会话关闭失败：" + ex.Message);
		}
	}

	public async Task SendAsync(GattConnection connection, byte[] wire)
	{
		shutdownCancellation.Token.ThrowIfCancellationRequested();
		if (connection.Closed)
		{
			throw new IOException("蓝牙会话已关闭");
		}
		Guid key = ((connection.WriteUuid == Characteristic(10754)) ? Characteristic(10755) : Characteristic(10753));
		GattLocalCharacteristic characteristic = characteristics[key];
		GattSubscribedClient client = characteristic.SubscribedClients.FirstOrDefault((GattSubscribedClient c) => c.Session.DeviceId.Id == connection.Id);
		if (client == null)
		{
			throw new IOException("手机尚未订阅分享通知");
		}
		int size = Math.Max(1, client.Session.MaxPduSize - 3);
		for (int offset = 0; offset < wire.Length; offset += size)
		{
			using CancellationTokenSource pending = CancellationTokenSource.CreateLinkedTokenSource(shutdownCancellation.Token);
			pending.CancelAfter(TimeSpan.FromSeconds(10L));
			GattClientNotificationResult gattClientNotificationResult = await characteristic.NotifyValueAsync(Buffer(wire.AsSpan(offset, Math.Min(size, wire.Length - offset)).ToArray()), client).AsTask(pending.Token);
			if (gattClientNotificationResult.Status != GattCommunicationStatus.Success)
			{
				throw new IOException($"分享通知失败：{gattClientNotificationResult.Status}");
			}
		}
	}

	public void Advertise(byte[] serviceData)
	{
		if (provider == null)
		{
			throw new InvalidOperationException("服务未创建");
		}
		provider.StartAdvertising(new GattServiceProviderAdvertisingParameters
		{
			IsConnectable = true,
			IsDiscoverable = true,
			ServiceData = Buffer(serviceData)
		});
		advertising = true;
	}

	public static async Task<object> ProbeAsync()
	{
		using GattTransport transport = new GattTransport();
		await transport.CreateAsync();
		return new
		{
			service = DiscoveryCodec.ServiceUuid,
			created = true,
			advertised = false,
			characteristics = transport.characteristics.Values.Select((GattLocalCharacteristic c) => new
			{
				Uuid = c.Uuid,
				properties = c.CharacteristicProperties.ToString()
			}).ToArray()
		};
	}

	public static async Task<object> ProbeAdvertisementAsync(string mode)
	{
		bool flag;
		switch (mode)
		{
		case "share":
		case "empty":
		case "generic":
			flag = true;
			break;
		default:
			flag = false;
			break;
		}
		if (!flag)
		{
			throw new ArgumentException("无效的广播诊断模式");
		}
		Guid uuid = ((mode == "generic") ? new Guid("208df819-d868-4b83-ac33-79e2a1b0eff7") : DiscoveryCodec.ServiceUuid);
		using GattTransport transport = new GattTransport();
		await transport.CreateAsync(uuid);
		byte[] bytes = RandomNumberGenerator.GetBytes(6);
		bytes[0] = (byte)((bytes[0] | 2) & 0xFE);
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
		list.AddRange(bytes);
		byte[] inner = list.ToArray();
		List<string> statuses = new List<string>();
		object gate = new object();
		transport.Status += delegate(string item)
		{
			lock (gate)
			{
				statuses.Add(item);
			}
		};
		transport.Advertise((mode == "empty") ? Array.Empty<byte>() : inner);
		await Task.Delay(5000);
		string status = transport.provider.AdvertisementStatus.ToString();
		lock (gate)
		{
			return new
			{
				service = uuid,
				mode = mode,
				payloadLength = ((!(mode == "empty")) ? inner.Length : 0),
				status = status,
				statuses = statuses.ToArray(),
				scope = "Temporary five-second advertisement capability probe using a synthetic identifier; no adapter MAC, handshake or transfer"
			};
		}
	}

	public static async Task<object> ProbeReferenceAsync(string mode)
	{
		bool flag;
		switch (mode)
		{
		case "custom":
		case "fdee":
		case "fe35":
			flag = true;
			break;
		default:
			flag = false;
			break;
		}
		if (!flag)
		{
			throw new ArgumentException("Invalid diagnostic UUID mode");
		}
		Guid guid = ((mode == "fdee") ? new Guid("0000FDEE-0000-1000-8000-00805F9B34FB") : ((!(mode == "fe35")) ? new Guid("208df819-d868-4b83-ac33-79e2a1b0eff7") : DiscoveryCodec.ServiceUuid));
		Guid uuid = guid;
		Guid characteristicUuid = ((mode == "custom") ? new Guid("208df819-d868-4b83-ac33-79e2a1b0eff8") : new Guid("0000FDEF-0000-1000-8000-00805F9B34FB"));
		GattServiceProviderResult gattServiceProviderResult = await GattServiceProvider.CreateAsync(uuid);
		if (gattServiceProviderResult.Error != BluetoothError.Success)
		{
			throw new IOException(gattServiceProviderResult.Error.ToString());
		}
		GattServiceProvider service = gattServiceProviderResult.ServiceProvider;
		GattLocalCharacteristicResult gattLocalCharacteristicResult = await service.Service.CreateCharacteristicAsync(characteristicUuid, new GattLocalCharacteristicParameters
		{
			CharacteristicProperties = GattCharacteristicProperties.Read,
			StaticValue = Buffer(new byte[1] { 1 })
		});
		if (gattLocalCharacteristicResult.Error != BluetoothError.Success)
		{
			throw new IOException(gattLocalCharacteristicResult.Error.ToString());
		}
		List<string> statuses = new List<string>();
		object gate = new object();
		service.AdvertisementStatusChanged += delegate(GattServiceProvider _, GattServiceProviderAdvertisementStatusChangedEventArgs args)
		{
			lock (gate)
			{
				statuses.Add($"{args.Status}/{args.Error}");
			}
		};
		service.StartAdvertising(new GattServiceProviderAdvertisingParameters
		{
			IsConnectable = true,
			IsDiscoverable = true
		});
		try
		{
			await Task.Delay(5000);
			lock (gate)
			{
				return new
				{
					uuid = uuid,
					mode = mode,
					status = service.AdvertisementStatus.ToString(),
					statuses = statuses.ToArray(),
					scope = "Five-second diagnostic service with constant read value only"
				};
			}
		}
		finally
		{
			service.StopAdvertising();
		}
	}

	private Task StopAsync()
	{
		lock (lifetimeGate)
		{
			if (shutdown != null)
			{
				return shutdown;
			}
			shutdownCancellation.Cancel();
			Task drain = callbacks.CloseAsync();
			foreach (GattLocalCharacteristic value in characteristics.Values)
			{
				value.WriteRequested -= Write;
				value.ReadRequested -= Read;
			}
			foreach (GattConnection value2 in connections.Values)
			{
				value2.Closed = true;
			}
			try
			{
				if (advertising)
				{
					provider?.StopAdvertising();
					advertising = false;
				}
			}
			catch (Exception ex)
			{
				this.Status?.Invoke("GATT 停止广播失败：" + ex.Message);
			}
			return shutdown = FinishStopAsync(drain);
		}
	}

	private async Task FinishStopAsync(Task drain)
	{
		await drain;
		FrameReceived = null;
		provider = null;
		characteristics.Clear();
		foreach (GattConnection value in connections.Values)
		{
			value.Dispose();
		}
		connections.Clear();
		shutdownCancellation.Dispose();
	}

	public void Dispose()
	{
		StopAsync();
	}

	public ValueTask DisposeAsync()
	{
		return new ValueTask(StopAsync());
	}
}
