using System.Security.Cryptography;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Security.Cryptography;

namespace HmsDiscovery;

// The same paired phone may send many advertisements in a short burst. Request
// one login check on approach. Renew only after a quiet interval or a failed
// login with backoff. No advertisement on its own can grant an approval.
internal sealed class NearbyAccountState(TimeProvider clock) : IDisposable
{
    private AccountSession? account;
    private AccountHints hints = new(clock);
    private long? lastSeen, lastAttempt;

    internal bool Observe(Endpoint endpoint, ReadOnlySpan<byte> data)
    {
        if (account != null) hints.Add(endpoint, data, account.Digest);
        var now = clock.GetTimestamp();
        bool approach = !lastSeen.HasValue || clock.GetElapsedTime(lastSeen.Value, now) >= TimeSpan.FromSeconds(30);
        lastSeen = now;
        if (!approach && (account != null || lastAttempt.HasValue &&
            clock.GetElapsedTime(lastAttempt.Value, now) < TimeSpan.FromMinutes(2))) return false;
        lastAttempt = now;
        return true;
    }

    internal void Update(AccountSession? current)
    {
        if (current is { IsValidNonAnonymous: true } && Matches(current)) return;
        account?.Dispose();
        account = current is { IsValidNonAnonymous: true } ? new AccountSession(current.Digest) : null;
        hints = new(clock);
    }

    private bool Matches(AccountSession current) => account != null && current.IsValidNonAnonymous &&
        CryptographicOperations.FixedTimeEquals(account.Digest, current.Digest);

    internal AccountMatches? ForOffer(AccountSession current) => Matches(current) ? hints.Resolve() : null;

    public void Dispose()
    {
        Update(null);
        lastSeen = lastAttempt = null;
    }
}

/// <summary>Passive, paired-device-only observer. It can start while HMS is unavailable.</summary>
public sealed class PassiveAccountObserver : IDisposable
{
    private readonly object gate = new();
    private readonly NearbyAccountState state = new(TimeProvider.System);
    private readonly BluetoothLEAdvertisementWatcher? watcher;
    private readonly Action? onApproach;
    private HashSet<ulong> addresses;
    private bool disposed;

    // CommShare already owns a proximity watcher. Share its advertisements
    // without starting a second radio scan or retaining an unverified address.
    public PassiveAccountObserver() => addresses = [];

    private PassiveAccountObserver(BluetoothLEAdvertisementWatcher watcher, HashSet<ulong> addresses, Action? onApproach)
    {
        this.watcher = watcher;
        this.addresses = addresses;
        this.onApproach = onApproach;
    }

    public static async Task<PassiveAccountObserver?> TryStartAsync(CancellationToken token = default,
        Action? onApproach = null)
    {
        PassiveAccountObserver? observer = null;
        try
        {
            var radio = await BluetoothAdapter.GetDefaultAsync().AsTask(token);
            if (radio == null) return null;
            var phones = await AccountScan.PairedAsync(true, token);
            var endpoints = await AccountScan.PairedAsync(false, token);
            var watcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Passive,
                AllowExtendedAdvertisements = radio.IsExtendedAdvertisingSupported
            };
            observer = new PassiveAccountObserver(watcher, PairedAddresses(phones, endpoints), onApproach);
            watcher.Received += observer.OnReceived;
            watcher.Start();
            return observer;
        }
        catch
        {
            observer?.Dispose();
            token.ThrowIfCancellationRequested();
            return null;
        }
    }

    internal static HashSet<ulong> PairedAddresses(IReadOnlyList<(ulong Address, Guid Container)> phones,
        IEnumerable<(ulong Address, Guid Container)> endpoints)
    {
        if (phones.Count != 1 || phones[0].Container == Guid.Empty) return [];
        return endpoints.Distinct().GroupBy(p => p.Address)
            .Where(g => g.Count() == 1 && g.Single().Container == phones[0].Container)
            .Select(g => g.Key).ToHashSet();
    }

    internal void Bind(AccountSession session, HashSet<ulong> pairedAddresses)
    {
        lock (gate)
        {
            if (disposed) return;
            if (!addresses.SetEquals(pairedAddresses)) state.Dispose();
            addresses = pairedAddresses;
            state.Update(session);
        }
    }

    public void Invalidate()
    {
        lock (gate) state.Update(null);
    }

    internal AccountMatches? ForOffer(AccountSession session)
    {
        lock (gate) return disposed ? null : state.ForOffer(session);
    }

    public async Task<AccountMatches> SnapshotAsync(CancellationToken token = default)
    {
        using var current = await AccountSession.OpenAsync(token);
        return ForOffer(current) ?? new AccountMatches();
    }

    private void OnReceived(BluetoothLEAdvertisementWatcher _, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (ObserveAdvertisement(args)) onApproach?.Invoke();
    }

    public bool ObserveAdvertisement(BluetoothLEAdvertisementReceivedEventArgs args)
    {
        bool refresh = false;
        try
        {
            lock (gate)
            {
                if (disposed || !addresses.Contains(args.BluetoothAddress)) return false;
                var id = new Endpoint(args.BluetoothAddress, args.BluetoothAddressType);
                foreach (var part in args.Advertisement.GetSectionsByType(0x16))
                {
                    if (part.Data.Length is not (22 or 25 or 26 or 15)) continue;
                    CryptographicBuffer.CopyToByteArray(part.Data, out byte[] raw);
                    if (raw is [0xee, 0xfd, ..]) refresh |= state.Observe(id, raw);
                    else if (raw is [0x35, 0xfe, ..]) refresh |= state.Observe(id, raw.AsSpan(2));
                }
                foreach (var part in args.Advertisement.ManufacturerData)
                {
                    if (part.CompanyId != 0x027d || part.Data.Length is not (13 or 24)) continue;
                    CryptographicBuffer.CopyToByteArray(part.Data, out byte[] raw);
                    refresh |= state.Observe(id, raw);
                }
            }
            return refresh;
        }
        catch (Exception) { return false; }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            state.Dispose();
        }
        if (watcher == null) return;
        watcher.Received -= OnReceived;
        try { watcher.Stop(); } catch { }
    }
}
