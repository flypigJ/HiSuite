#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.WiFiDirect;

namespace NearbyShare;

internal sealed class ShareHotspot : IDisposable
{
	internal const string BusyMessage = "Wi-Fi 直连正在使用中。请先暂停通信共享、投屏或移动热点。";

	// One Windows adapter also appears once per packet filter. Those filter
	// interfaces cannot host IP connections and can linger after a group closes.
	private static bool IsDirectAdapter(NetworkInterface n) =>
		n.Description.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase) &&
		(n.Supports(NetworkInterfaceComponent.IPv4) || n.Supports(NetworkInterfaceComponent.IPv6));

	internal static int ActiveCount => NetworkInterface.GetAllNetworkInterfaces().Count(n =>
		IsDirectAdapter(n) && n.OperationalStatus == OperationalStatus.Up);

	internal static bool InUse => ActiveCount != 0;

	// Never take over another service's group. StartAsync checks again at publication time.
	internal static async Task WaitForFreeAsync(int seconds, Action<string, object>? log, CancellationToken token)
	{
		if (!InUse) return;
		log?.Invoke("direct-busy", new { waitSeconds = seconds });
		using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
		timeout.CancelAfter(TimeSpan.FromSeconds(seconds));
		try
		{
			do { await Task.Delay(1000, timeout.Token); } while (InUse);
		}
		catch (OperationCanceledException) when (!token.IsCancellationRequested)
		{
			throw new IOException(BusyMessage);
		}
		log?.Invoke("direct-available", new { available = true });
	}

	private WiFiDirectAdvertisementPublisher? publisher;

	private WiFiDirectConnectionListener? listener;

	private readonly List<WiFiDirectDevice> devices = new List<WiFiDirectDevice>();

	private readonly object gate = new object();

	private bool stopped;

	public IPAddress? Address { get; private set; }

	public string? Mac { get; private set; }

	public string Ssid { get; } = "DIRECT-NearbyShare-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));

	public string Passphrase { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

	public event Action<string>? Status;

	private static Dictionary<string, string[]> DirectAddresses()
	{
		return (from n in NetworkInterface.GetAllNetworkInterfaces()
			where IsDirectAdapter(n)
			select n).ToDictionary((NetworkInterface n) => n.Id, (NetworkInterface n) => (from a in n.GetIPProperties().UnicastAddresses
			where a.Address.AddressFamily == AddressFamily.InterNetwork
			select a.Address.ToString()).ToArray());
	}

	public async Task StartAsync(CancellationToken cancellationToken = default(CancellationToken))
	{
		if (publisher != null || stopped)
		{
			throw new InvalidOperationException("无线热点已启动或已关闭");
		}
		if (InUse)
		{
			throw new IOException(BusyMessage);
		}
		Dictionary<string, string[]> before = DirectAddresses();
		TaskCompletionSource started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		publisher = new WiFiDirectAdvertisementPublisher();
		publisher.Advertisement.IsAutonomousGroupOwnerEnabled = true;
		publisher.Advertisement.LegacySettings.IsEnabled = true;
		publisher.Advertisement.LegacySettings.Ssid = Ssid;
		publisher.Advertisement.LegacySettings.Passphrase.Password = Passphrase;
		publisher.StatusChanged += delegate(WiFiDirectAdvertisementPublisher _, WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
		{
			this.Status?.Invoke($"无线热点：{args.Status} / {args.Error}");
			if (args.Status == WiFiDirectAdvertisementPublisherStatus.Started)
			{
				started.TrySetResult();
			}
			else if (args.Status == WiFiDirectAdvertisementPublisherStatus.Aborted)
			{
				started.TrySetException(new IOException($"无线热点启动失败：{args.Error}"));
			}
		};
		listener = new WiFiDirectConnectionListener();
		listener.ConnectionRequested += ConnectionRequested;
		try
		{
			publisher.Start();
			await started.Task.WaitAsync(TimeSpan.FromSeconds(15L), cancellationToken);
			DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15.0);
			while (DateTimeOffset.UtcNow < deadline)
			{
				cancellationToken.ThrowIfCancellationRequested();
				string[] value;
				(NetworkInterface, IPAddress)[] array = (from n in NetworkInterface.GetAllNetworkInterfaces()
					where IsDirectAdapter(n) && n.OperationalStatus == OperationalStatus.Up
					select n).SelectMany((NetworkInterface n) => from a in n.GetIPProperties().UnicastAddresses
					where a.Address.AddressFamily == AddressFamily.InterNetwork && !a.Address.ToString().StartsWith("169.254.") && (!before.TryGetValue(n.Id, out value) || !((ReadOnlySpan<string>)value).Contains(a.Address.ToString()))
					select (Nic: n, Ip: a.Address)).ToArray();
				if (array.Length == 1)
				{
					byte[] addressBytes = array[0].Item1.GetPhysicalAddress().GetAddressBytes();
					if (addressBytes.Length != 6)
					{
						throw new IOException("无线热点缺少有效地址");
					}
					Address = array[0].Item2;
					Mac = string.Join(':', addressBytes.Select((byte b) => b.ToString("x2")));
					return;
				}
				if (array.Length > 1)
				{
					throw new IOException("出现多个无线热点接口，无法确定分享接口");
				}
				await Task.Delay(250, cancellationToken);
			}
			throw new IOException("无线热点已启动，但未获得 IPv4 地址");
		}
		catch
		{
			Dispose();
			throw;
		}
	}

	private async void ConnectionRequested(WiFiDirectConnectionListener sender, WiFiDirectConnectionRequestedEventArgs args)
	{
		using WiFiDirectConnectionRequest request = args.GetConnectionRequest();
		try
		{
			WiFiDirectDevice wiFiDirectDevice = await WiFiDirectDevice.FromIdAsync(request.DeviceInformation.Id);
			lock (gate)
			{
				if (stopped)
				{
					wiFiDirectDevice?.Dispose();
				}
				else if (wiFiDirectDevice != null)
				{
					devices.Add(wiFiDirectDevice);
				}
			}
			this.Status?.Invoke("设备已加入无线连接，文件传输仍需单独确认");
		}
		catch (Exception ex)
		{
			this.Status?.Invoke("无线连接请求失败：" + ex.Message);
		}
	}

	public static async Task<object> ProbeAsync()
	{
		using ShareHotspot hotspot = new ShareHotspot();
		List<string> statuses = new List<string>();
		object sync = new object();
		hotspot.Status += delegate(string s)
		{
			lock (sync)
			{
				statuses.Add(s);
			}
		};
		await hotspot.StartAsync();
		await Task.Delay(2000);
		lock (sync)
		{
			return new
			{
				passed = true,
				created = true,
				address = hotspot.Address?.ToString(),
				hasMac = (hotspot.Mac != null),
				ssidPrefix = "DIRECT-NearbyShare-",
				statuses = statuses.ToArray(),
				scope = "Temporary owned WPA2 Wi-Fi Direct legacy hotspot; generated password kept in memory and stopped at probe exit"
			};
		}
	}

	public void Dispose()
	{
		lock (gate)
		{
			if (stopped)
			{
				return;
			}
			stopped = true;
			foreach (WiFiDirectDevice device in devices)
			{
				device.Dispose();
			}
			devices.Clear();
		}
		if (listener != null)
		{
			listener.ConnectionRequested -= ConnectionRequested;
			listener = null;
		}
		WiFiDirectAdvertisementPublisher wiFiDirectAdvertisementPublisher = publisher;
		publisher = null;
		try
		{
			if ((object)wiFiDirectAdvertisementPublisher != null && wiFiDirectAdvertisementPublisher.Status == WiFiDirectAdvertisementPublisherStatus.Started)
			{
				wiFiDirectAdvertisementPublisher.Stop();
			}
		}
		catch (Exception ex)
		{
			this.Status?.Invoke("无线热点清理失败：" + ex.Message);
		}
		finally
		{
			Address = null;
			Mac = null;
		}
	}
}
