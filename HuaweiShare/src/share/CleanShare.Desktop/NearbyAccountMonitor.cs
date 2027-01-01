using HmsDiscovery;

namespace CleanShare.Desktop;

// Runs on the tray UI thread. A check is shared by the device picker and
// receiver only while both are observing the same Windows session and radio.
internal sealed class NearbyAccountMonitor(
    Func<PassiveAccountObserver?> observer,
    Func<CancellationToken, PassiveAccountObserver?, Task<AccountTrustSnapshot>>? inspect = null) : IDisposable
{
    private readonly Func<CancellationToken, PassiveAccountObserver?, Task<AccountTrustSnapshot>> query =
        inspect ?? IncomingTrustVerifier.QueryTrustSnapshotAsync;
    private CancellationTokenSource? checking;
    private Task<AccountTrustSnapshot?>? pending;
    private PassiveAccountObserver? checkingRadio, verifiedRadio;
    private AccountTrustSnapshot? current;
    private int generation;
    private bool locked, suspended, disposed;
    internal AccountTrustSnapshot? Current => !Blocked && ReferenceEquals(verifiedRadio, observer()) ? current : null;
    internal bool Ready => checking == null && Current is { Level: AccountTrustLevel.VerifiedAndLinked, HasPhoneLink: true };
    internal bool Blocked => locked || suspended || disposed;
    internal event Action<AccountTrustSnapshot?>? Changed;

    internal bool CanAccept(bool optedIn, bool verifiedOffer) => Ready && optedIn && verifiedOffer;

    // Incoming callbacks can be queued before the UI processes a lock or receiver restart.
    internal int Generation => Volatile.Read(ref generation);
    internal bool CanReceive(int started, bool receiving, bool paused) =>
        started == Generation && !Blocked && receiving && !paused;

    internal Task<AccountTrustSnapshot?> RefreshAsync()
    {
        if (Blocked) return Task.FromResult<AccountTrustSnapshot?>(null);
        var radio = observer();
        if (checking != null && ReferenceEquals(checkingRadio, radio)) return pending!;
        if (checking != null || current != null && !ReferenceEquals(verifiedRadio, radio)) Reset();
        checkingRadio = radio;
        checking = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        return pending = CheckAsync(checking, radio);
    }

    private async Task<AccountTrustSnapshot?> CheckAsync(CancellationTokenSource attempt, PassiveAccountObserver? radio)
    {
        // Publish the pending task before a synchronously completing test or provider can report a result.
        await Task.Yield();
        AccountTrustSnapshot? result = null;
        try
        {
            attempt.Token.ThrowIfCancellationRequested();
            result = await query(attempt.Token, radio).WaitAsync(attempt.Token);
            if (attempt.IsCancellationRequested) result = null;
        }
        catch (Exception) { /* An unavailable provider always requires manual confirmation. */ }
        finally { attempt.Dispose(); }

        if (checking != attempt) return null;
        checking = null;
        pending = null;
        checkingRadio = null;
        if (Blocked || !ReferenceEquals(radio, observer()))
        {
            Reset();
            return null;
        }
        if (result is { Level: AccountTrustLevel.VerifiedAndLinked, HasPhoneLink: false }) result = null;
        if (result == null) radio?.Invalidate();
        verifiedRadio = radio;
        current = result;
        Changed?.Invoke(result);
        return result;
    }

    internal void ReceiverChanging()
    {
        // A local-only login has no dependency on the background receiver.
        if (checking != null || current?.HasPhoneLink == true || verifiedRadio != null || observer() != null)
            Reset();
        else
            Interlocked.Increment(ref generation);
    }

    internal void Reset()
    {
        Interlocked.Increment(ref generation);
        var attempt = checking;
        checking = null;
        checkingRadio = null;
        pending = null;
        verifiedRadio = null;
        current = null;
        attempt?.Cancel();
        observer()?.Invalidate();
        Changed?.Invoke(null);
    }

    internal void SetSession(bool? isLocked = null, bool? isSuspended = null)
    {
        locked = isLocked ?? locked;
        suspended = isSuspended ?? suspended;
        Reset();
    }

    public void Dispose()
    {
        disposed = true;
        Reset();
    }
}
