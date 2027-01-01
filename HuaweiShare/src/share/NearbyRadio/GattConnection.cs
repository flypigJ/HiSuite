#nullable disable warnings
using System;
using System.Threading;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Foundation;

namespace NearbyShare;

internal sealed class GattConnection : IDisposable
{
	public string Id { get; }

	internal FrameStream Stream { get; } = new FrameStream();

	internal SemaphoreSlim Gate { get; } = new SemaphoreSlim(1, 1);

	internal GattSession Session { get; }

	internal Guid WriteUuid { get; set; }

	internal bool Closed { get; set; }

	internal TypedEventHandler<GattSession, GattSessionStatusChangedEventArgs>? StatusHandler { get; set; }

	public GattConnection(GattSession session, Guid writeUuid)
	{
		Session = session;
		Id = session.DeviceId.Id;
		WriteUuid = writeUuid;
	}

	public void Dispose()
	{
		Closed = true;
		if (StatusHandler != null)
		{
			Session.SessionStatusChanged -= StatusHandler;
			StatusHandler = null;
		}
	}
}
