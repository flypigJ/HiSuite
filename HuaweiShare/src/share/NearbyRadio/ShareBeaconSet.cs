#nullable disable warnings
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace NearbyShare;

internal sealed class ShareBeaconSet : IDisposable
{
	private readonly ShareAdvertisement[] advertisements;

	public bool Started => advertisements.All((ShareAdvertisement a) => a.AdvertisementStatus == "Started");

	public string[] States => advertisements.Select((ShareAdvertisement a) => a.AdvertisementStatus).ToArray();

	public event Action<string>? Status;

	public ShareBeaconSet(byte[] mac, byte[] spki, string? samePacketName = null)
	{
		advertisements = new ShareAdvertisement[3]
		{
			new ShareAdvertisement(ShareAdvertisement.DiscoveryPayload(mac), 637, samePacketName),
			new ShareAdvertisement(ShareAdvertisement.SecurePayload(spki, 31), 637),
			new ShareAdvertisement(ShareAdvertisement.SecurePayload(spki, 30), 637)
		};
		for (int i = 0; i < advertisements.Length; i++)
		{
			int index = i;
			advertisements[i].Status += delegate(string s)
			{
				this.Status?.Invoke($"{index}: {s}");
			};
		}
	}

	public void Start()
	{
		try
		{
			ShareAdvertisement[] array = advertisements;
			for (int i = 0; i < array.Length; i++)
			{
				array[i].Start();
			}
		}
		catch
		{
			Dispose();
			throw;
		}
	}

	public void Dispose()
	{
		ShareAdvertisement[] array = advertisements;
		for (int i = 0; i < array.Length; i++)
		{
			array[i].Dispose();
		}
	}

	public static async Task<object> ProbeAsync()
	{
		using RSA rsa = RSA.Create(2048);
		byte[] bytes = RandomNumberGenerator.GetBytes(6);
		bytes[0] = (byte)((bytes[0] | 2) & 0xFE);
		using ShareBeaconSet beacons = new ShareBeaconSet(bytes, rsa.ExportSubjectPublicKeyInfo());
		object gate = new object();
		List<string> events = new List<string>();
		beacons.Status += delegate(string s)
		{
			lock (gate)
			{
				events.Add(s);
			}
		};
		beacons.Start();
		await Task.Delay(5000);
		lock (gate)
		{
			return new
			{
				started = beacons.Started,
				states = beacons.States,
				events = events.ToArray(),
				scope = "Three manufacturer publishers with generated public-key hash and synthetic adapter identifier only"
			};
		}
	}

	public static async Task<object> ProbeWithGattAsync()
	{
		object gate;
		List<string> events;
		using (RSA rsa = RSA.Create(2048))
		{
			byte[] bytes = RandomNumberGenerator.GetBytes(6);
			bytes[0] = (byte)((bytes[0] | 2) & 0xFE);
			using ShareBeaconSet beacons = new ShareBeaconSet(bytes, rsa.ExportSubjectPublicKeyInfo());
			using GattTransport gatt = new GattTransport();
			gate = new object();
			events = new List<string>();
			beacons.Status += Log;
			gatt.Status += Log;
			await gatt.CreateAsync();
			gatt.Advertise(ShareAdvertisement.ScanResponsePayload("Nearby-PC"));
			beacons.Start();
			await Task.Delay(5000);
			lock (gate)
			{
				return new
				{
					started = (beacons.Started && gatt.AdvertisementStatus == "Started"),
					states = beacons.States,
					gatt = gatt.AdvertisementStatus,
					events = events.ToArray(),
					scope = "Complete independent discovery capability probe using generated identifiers only; phone discovery unverified"
				};
			}
		}
		void Log(string s)
		{
			lock (gate)
			{
				events.Add(s);
			}
		}
	}
}
