using HmsDiscovery;

namespace CommShare.Desktop;

// Owned by the tray thread. The snapshot controls availability, never the
// peer's identity. Each connection still needs a fresh session and peer proof.
internal sealed class AutoConnectTrust(CancellationToken lifetime,
    Func<CancellationToken, Task<AccountTrustSnapshot>>? query = null)
{
    internal PassiveAccountObserver Observer { get; } = new();
    private Task? pending;
    private long checkedAt;
    private int revision;
    internal AccountTrustSnapshot? Snapshot { get; private set; }
    internal event Action? Changed;
    internal static bool Verified(AccountTrustSnapshot? snapshot) =>
        snapshot?.Level is AccountTrustLevel.VerifiedUnlinked or AccountTrustLevel.VerifiedAndLinked;

    // Coalesce discovery, menu opening and BLE/network events. Reopening the
    // menu and waking the PC can retry a failed check without restarting.
    internal async Task<bool> CheckAsync(CancellationToken token, bool refresh = false)
    {
        if (lifetime.IsCancellationRequested || token.IsCancellationRequested) return false;
        if (pending == null && (refresh || Snapshot == null || Environment.TickCount64 - checkedAt >= 30000))
            pending = InspectAsync(revision);
        if (pending is { } running)
        {
            try { await running.WaitAsync(token); }
            catch (OperationCanceledException) { return false; }
        }
        return !lifetime.IsCancellationRequested && !token.IsCancellationRequested && Verified(Snapshot);
    }

    private async Task InspectAsync(int start)
    {
        await Task.Yield();
        AccountTrustSnapshot next;
        try
        {
            next = query != null ? await query(lifetime) :
                await IncomingTrustVerifier.QueryTrustSnapshotAsync(lifetime, Observer);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return; }
        catch (Exception ex) { next = AccountTrustSnapshot.Unavailable(ex); }
        finally { pending = null; }
        if (revision == start && !lifetime.IsCancellationRequested) Set(next);
        else Observer.Invalidate();
    }

    internal void ReportFailure(Exception error)
    {
        if (lifetime.IsCancellationRequested) return;
        ++revision; // Discard an older successful query still in flight.
        Observer.Invalidate();
        Set(AccountTrustSnapshot.Unavailable(error));
    }

    private void Set(AccountTrustSnapshot next)
    {
        checkedAt = Environment.TickCount64;
        Snapshot = next;
        Changed?.Invoke();
    }
}
