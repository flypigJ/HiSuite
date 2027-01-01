using System.Net;
using System.Net.Sockets;
using NearbyShare;

namespace CleanShare.LiveProbe;

// A BLE invitation owns no Wi-Fi resources. Provision a private group only for a
// verified request and release it as soon as its TCP session ends or times out.
internal sealed class ReceiverLink(
    Func<TcpClient, IPAddress, ReceiverLink.Peer, CancellationToken, Task> serve,
    Action<bool> stateChanged, Action<string, object> log, CancellationToken owner,
    ReceiverLink.CreateGroup? createGroup = null) : IAsyncDisposable
{
    internal sealed record Peer(string DeviceId, byte[] PublicHash);
    internal delegate Task<(IDisposable Owner, P2pConfiguration Details)?> CreateGroup(CancellationToken ct);

    private readonly CancellationTokenSource lifetime = CancellationTokenSource.CreateLinkedTokenSource(owner);
    private readonly SemaphoreSlim gate = new(1, 1);
    private Peer? current;
    private P2pConfiguration? configuration;
    private Task? session;

    private async Task<(IDisposable Owner, P2pConfiguration Details)?> OpenGroupAsync(CancellationToken ct)
    {
        if (ShareHotspot.InUse) return null;
        var group = new ShareHotspot();
        try
        {
            group.Status += s => log("hotspot-status", new { status = s });
            await group.StartAsync(ct);
            return (group, new P2pConfiguration(group.Address!, group.Ssid, group.Mac!, group.Passphrase, 0, 0, false));
        }
        catch { group.Dispose(); throw; }
    }

    internal async Task<P2pConfiguration?> TryOpenAsync(Peer peer)
    {
        await gate.WaitAsync(lifetime.Token);
        try
        {
            lifetime.Token.ThrowIfCancellationRequested();
            if (current != null) return ReferenceEquals(current, peer) ? configuration : null;
            IDisposable? group = null;
            TcpListener? listener = null;
            try
            {
                stateChanged(true);
                var created = await (createGroup ?? OpenGroupAsync)(lifetime.Token);
                if (created == null) { stateChanged(false); return null; }
                group = created.Value.Owner;
                listener = new TcpListener(created.Value.Details.Address, 0);
                listener.Start(1);
                var endpoint = (IPEndPoint)listener.LocalEndpoint;
                configuration = created.Value.Details with { Port = checked((ushort)endpoint.Port) };
                current = peer;
                session = ServeAsync(listener, group, endpoint.Address, peer);
                return configuration;
            }
            catch
            {
                listener?.Stop();
                group?.Dispose();
                stateChanged(false);
                throw;
            }
        }
        finally { gate.Release(); }
    }

    private async Task ServeAsync(TcpListener listener, IDisposable group, IPAddress local, Peer peer)
    {
        try
        {
            using var join = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            join.CancelAfter(TimeSpan.FromSeconds(45));
            using var client = await listener.AcceptTcpClientAsync(join.Token);
            listener.Stop();
            await serve(client, local, peer, lifetime.Token);
        }
        catch (OperationCanceledException) { }
        catch (Exception error) { log("receive-channel-closed", new { error = error.GetType().Name }); }
        finally
        {
            listener.Stop();
            group.Dispose();
            await gate.WaitAsync();
            try
            {
                current = null;
                configuration = null;
                if (!lifetime.IsCancellationRequested) stateChanged(false);
            }
            finally { gate.Release(); }
        }
    }

    public async ValueTask DisposeAsync()
    {
        lifetime.Cancel();
        await gate.WaitAsync();
        Task? pending = session;
        gate.Release();
        if (pending != null) await pending;
        gate.Dispose();
        lifetime.Dispose();
    }
}
