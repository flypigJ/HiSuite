using System.Globalization;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using HmsDiscovery;
using HwCommShare.Independent;
using Microsoft.Win32;
using Windows.Networking.Connectivity;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Enumeration;

namespace CommShare.Desktop;

internal sealed class AutoConnectCoordinator : IDisposable
{
    private readonly AutoConnectPolicy policy;
    private readonly AutoConnectTrust account;
    private bool accountAvailable, accountSession;
    private readonly Func<bool> canUseSavedPhone;
    private readonly Func<bool> grantReady;
    private readonly Func<bool> hasActiveSession;
    private readonly Func<bool> needsUnboundDiscovery;
    private readonly Action<bool> startAutoSharing;
    private readonly Action<NearbyDevice?> onUnboundCandidate;
    private readonly Action<Action> invokeUi;
    private readonly Func<CancellationToken, Task<WifiReadiness>> ensureWifi;
    private readonly CancellationTokenSource lifetime = new();
    private CancellationTokenSource? pending;
    private bool recheck, wakePending, suspended, lidClosed;
    private readonly object watcherGate = new();
    private BluetoothLEAdvertisementWatcher? proximityWatcher;
    private HashSet<ulong> watchedLeAddresses = [];
    private long lastProximityTriggerMs;
    private bool started;
    private bool disposed;

    internal AutoConnectCoordinator(
        AutoConnectMode mode,
        Func<bool> canUseSavedPhone,
        Func<bool> grantReady,
        Func<bool> hasActiveSession,
        Func<bool> needsUnboundDiscovery,
        Action<bool> startAutoSharing,
        Action<NearbyDevice?> onUnboundCandidate,
        Action<Action> invokeUi,
        Func<CancellationToken, Task<WifiReadiness>> ensureWifi,
        AutoConnectTrust? account = null)
    {
        policy = new(mode);
        this.account = account ?? new AutoConnectTrust(lifetime.Token);
        this.account.Changed += AccountChanged;
        this.canUseSavedPhone = canUseSavedPhone;
        this.grantReady = grantReady;
        this.hasActiveSession = hasActiveSession;
        this.needsUnboundDiscovery = needsUnboundDiscovery;
        this.startAutoSharing = startAutoSharing;
        this.onUnboundCandidate = onUnboundCandidate;
        this.invokeUi = invokeUi;
        this.ensureWifi = ensureWifi;
    }

    internal AutoConnectMode Mode => policy.Mode;

    private void AccountChanged()
    {
        bool wasAvailable = accountAvailable;
        accountAvailable = AutoConnectTrust.Verified(account.Snapshot);
        if (disposed || Mode != AutoConnectMode.SameAccount) return;
        if (!accountAvailable)
        {
            CancelCheck();
            StopProximityWatcher();
            onUnboundCandidate(null);
        }
        else if (!wasAvailable && pending == null)
        {
            _ = StartProximityWatcherAsync();
            RequestCheck();
        }
    }

    internal void NotifyGrantReady() => RequestCheck();

    internal void SetMode(AutoConnectMode mode)
    {
        CancelCheck();
        policy.SetMode(mode);
        if (mode != AutoConnectMode.SameAccount) onUnboundCandidate(null);
        StopProximityWatcher();
        _ = StartProximityWatcherAsync();
        RequestCheck();
    }

    internal void Start()
    {
        if (started || disposed) return;
        started = true;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        try { NetworkInformation.NetworkStatusChanged += OnNetworkStatusChanged; }
        catch (System.Runtime.InteropServices.COMException) { } // Address and power notifications remain available.
        _ = StartProximityWatcherAsync();
        RequestCheck(waking: Mode == AutoConnectMode.Offline);
        _ = TrimAfterStartupAsync();
    }

    private async Task TrimAfterStartupAsync()
    {
        try
        {
            await Task.Delay(3000, lifetime.Token);
            MemoryTrimmer.TrimWorkingSet(compactLoh: true);
        }
        catch (OperationCanceledException) { }
    }

    internal void NotifyConnected()
    {
        CancelCheck();
        policy.RecordConnected();
        StopProximityWatcher();
    }

    internal void NotifyManualStop()
    {
        CancelCheck();
        policy.RecordManualStop();
        StopProximityWatcher();
    }

    internal void NotifyManualStart()
    {
        CancelCheck();
        policy.RecordManualStart();
    }

    internal void NotifyPairingCompleted()
    {
        NotifyManualStart();
        _ = StartProximityWatcherAsync();
        RequestCheck();
    }

    internal void NotifySessionEnd(string? failedAt, bool needsPairing, bool cancelled)
    {
        CancelCheck();
        int? retry = policy.RecordSessionEnd(failedAt, needsPairing, cancelled, Environment.TickCount64, accountSession);
        accountSession = false;
        if (!cancelled && !needsPairing) _ = StartProximityWatcherAsync();
        if (retry.HasValue) RequestCheck(delayMs: retry.Value);
    }

    internal void NotifyLidChanged(bool open)
    {
        lidClosed = !open;
        if (open) Resume();
        else
        {
            CancelCheck();
            StopProximityWatcher();
        }
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume) invokeUi(Resume);
        else if (e.Mode == PowerModes.Suspend) invokeUi(() =>
        {
            suspended = true;
            CancelCheck();
            StopProximityWatcher();
        });
    }

    private void Resume()
    {
        suspended = false;
        _ = StartProximityWatcherAsync();
        RequestCheck(waking: true);
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) =>
        invokeUi(() => RequestCheck(delayMs: 250));

    private void OnNetworkStatusChanged(object sender) => invokeUi(() =>
    {
        // NCSI can change from Internet to local-only without an address change.
        if (Mode == AutoConnectMode.Offline) RequestCheck(delayMs: 250);
    });

    private void CancelCheck()
    {
        var previous = pending;
        pending = null;
        recheck = wakePending = false;
        previous?.Cancel();
    }

    private void RequestCheck(bool waking = false, bool proximity = false, int delayMs = 0)
    {
        if (!started || disposed || suspended || lidClosed || hasActiveSession() || policy.Paused ||
            Mode == AutoConnectMode.Off) return;
        if (pending is not null)
        {
            recheck = true;
            wakePending |= waking;
            return;
        }
        if (waking) delayMs = Math.Max(delayMs, policy.RemainingRetryMs(Environment.TickCount64));
        pending = new CancellationTokenSource();
        _ = CheckAsync(pending, waking, proximity, delayMs);
    }

    private async Task CheckAsync(CancellationTokenSource check, bool waking, bool proximity, int delayMs)
    {
        var token = check.Token;
        bool CanStart() => !token.IsCancellationRequested && policy.CanAutoConnect(canUseSavedPhone(),
            grantReady(), hasActiveSession(), Environment.TickCount64, proximity || waking);
        try
        {
            long due = Environment.TickCount64 + delayMs;
            while (delayMs > 0)
            {
                await Task.Delay(delayMs, token);
                delayMs = (int)(due - Environment.TickCount64);
            }
            bool requireProof = Mode == AutoConnectMode.SameAccount;
            if (requireProof)
            {
                if (!await account.CheckAsync(token, refresh: waking) || token.IsCancellationRequested) return;
                _ = StartProximityWatcherAsync();
            }
            if (requireProof && needsUnboundDiscovery())
            {
                await ensureWifi(token);
                if (token.IsCancellationRequested || !needsUnboundDiscovery()) return;
                await DiscoverUnboundCandidateAsync(token);
                return;
            }
            if (!CanStart()) return;
            if (!requireProof && !await OfflineCheck.ConfirmAsync(waking, WindowsUplink.ReadAsync, token)) return;
            if (!CanStart()) return;
            var wifi = await ensureWifi(token);
            if (wifi == WifiReadiness.Blocked || !CanStart()) return;
            if (requireProof)
            {
                if (!await PrepareAccountAsync(waking || proximity, token) || !AutoConnectTrust.Verified(account.Snapshot)) return;
            }
            else if (wifi == WifiReadiness.Enabled)
            {
                // The newly enabled station may reconnect to a saved network.
                await Task.Delay(3000, token);
                if (!await OfflineCheck.ConfirmAsync(false, WindowsUplink.ReadAsync, token)) return;
            }

            // Remain on the UI thread from the last guard through session creation.
            if (!CanStart()) return;
            policy.RecordAttempt(Environment.TickCount64);
            accountSession = requireProof;
            startAutoSharing(requireProof);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (HmsAccountException ex) { if (!token.IsCancellationRequested) account.ReportFailure(ex); }
        catch (Exception) { } // Radio and network failures do not describe the local account.
        finally
        {
            check.Dispose();
            if (pending == check)
            {
                pending = null;
                bool again = recheck, wake = wakePending;
                recheck = wakePending = false;
                if (again) RequestCheck(waking: wake);
            }
        }
    }

    private static async Task<bool> PrepareAccountAsync(bool skipScan, CancellationToken token)
    {
        using var hms = await AccountSession.OpenAsync(token);
        if (!hms.IsValidNonAnonymous) throw new HmsAccountException("本机账号未核验。");
        if (!TryPrepareExpectedAccountProof(hms, out ulong targetAddress, out bool verified))
            return false;

        // A locked phone need not advertise. The engine always checks the
        // account proof for this mode, even when we skip the optional BLE scan.
        if (!verified && !skipScan)
        {
            try
            {
                using var quick = CancellationTokenSource.CreateLinkedTokenSource(token);
                quick.CancelAfter(TimeSpan.FromMilliseconds(1500));
                await AccountScan.WatchAsync(TimeSpan.FromMilliseconds(1200), null,
                    invitePairedPhones: true, quick.Token, stopWhen: m => m.IsPairedPhone(targetAddress));
            }
            catch (HmsAccountException) { throw; }
            catch (Exception) { } // This short BLE scan is optional.
            await hms.VerifyUnchangedAsync(token);
        }
        return !token.IsCancellationRequested;
    }

    private static bool TryPrepareExpectedAccountProof(AccountSession hms, out ulong targetAddress, out bool alreadyVerifiedPeer)
    {
        targetAddress = 0;
        alreadyVerifiedPeer = false;
        if (!File.Exists(ProductStorage.TargetFile)) return false;
        string targetText = File.ReadAllText(ProductStorage.TargetFile).Trim();
        string compact = targetText.Replace(":", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
        if (compact.Length != 12 || !ulong.TryParse(compact, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out targetAddress))
            return false;
        LocalIdentity identity;
        IndependentBinding binding;
        try
        {
            identity = new IndependentIdentityStore(ProductStorage.Pairing).ReadIdentity();
            binding = new IndependentBindingStore(ProductStorage.Pairing).Read();
        }
        catch (Exception ex) when (ex is FileNotFoundException or IOException or InvalidDataException or CryptographicException)
        {
            return false;
        }
        byte[]? expected = null;
        byte[]? verified = null;
        try
        {
            if (identity.DeviceId != binding.OwnDeviceId) return false;
            byte[] context = SameAccountTrustStore.BuildContext(identity.DeviceId, binding.PeerConnDeviceId, targetText);
            expected = hms.ComputeTrustTag(context);
            SameAccountTrustStore.WriteExpectedProof(ProductStorage.Pairing, expected);
            verified = SameAccountTrustStore.ReadVerifiedPeerProof(ProductStorage.Pairing);
            alreadyVerifiedPeer = verified is not null && SameAccountTrustStore.Matches(expected, verified);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(binding.OwnEd25519Seed);
            if (expected is not null) CryptographicOperations.ZeroMemory(expected);
            if (verified is not null) CryptographicOperations.ZeroMemory(verified);
        }
    }

    private async Task DiscoverUnboundCandidateAsync(CancellationToken token)
    {
        onUnboundCandidate(null);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(12));
            var matches = await AccountScan.WatchAsync(TimeSpan.FromSeconds(10), null,
                invitePairedPhones: true, limit.Token, stopWhen: m => m.PairedPhoneCount > 0);
            if (matches.PairedPhoneCount == 0) return;
            var paired = await DeviceInformation.FindAllAsync(
                BluetoothDevice.GetDeviceSelectorFromPairingState(true),
                [
                    "System.Devices.Aep.DeviceAddress",
                    "System.Devices.Aep.Bluetooth.Cod.Major",
                    "System.Devices.Aep.Manufacturer",
                    "System.Devices.Aep.ModelName"
                ]).AsTask(limit.Token);
            var candidates = new List<NearbyDevice>();
            foreach (var item in paired)
            {
                var device = PhoneDiscovery.Candidate(
                    item.Name,
                    item.Properties.GetValueOrDefault("System.Devices.Aep.DeviceAddress"),
                    item.Properties.GetValueOrDefault("System.Devices.Aep.Bluetooth.Cod.Major"),
                    item.Properties.GetValueOrDefault("System.Devices.Aep.Manufacturer") as string,
                    item.Properties.GetValueOrDefault("System.Devices.Aep.ModelName") as string);
                if (device is null) continue;
                if (ulong.TryParse(device.Address.Replace(":", "", StringComparison.Ordinal),
                    NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong addr) &&
                    matches.IsPairedPhone(addr))
                {
                    candidates.Add(device with { AccountCandidate = true });
                }
            }
            if (candidates.Count == 1 && !limit.IsCancellationRequested && needsUnboundDiscovery() &&
                Mode == AutoConnectMode.SameAccount && AutoConnectTrust.Verified(account.Snapshot))
                onUnboundCandidate(candidates[0]);
        }
        catch (HmsAccountException) { throw; }
        catch (Exception) { }
    }

    private async Task StartProximityWatcherAsync()
    {
        if (!started || disposed || suspended || lidClosed || policy.Paused || proximityWatcher != null ||
            !AutoConnectTrust.Verified(account.Snapshot) ||
            Mode != AutoConnectMode.SameAccount || hasActiveSession()) return;
        try
        {
            if (!File.Exists(ProductStorage.TargetFile)) return;
            string compact = File.ReadAllText(ProductStorage.TargetFile).Trim().Replace(":", "", StringComparison.Ordinal);
            if (compact.Length != 12 || !ulong.TryParse(compact, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong targetAddress))
                return;
            var leAddresses = await AccountScan.PairedLeAddressesForPhoneAsync(targetAddress, lifetime.Token);
            var radio = await BluetoothAdapter.GetDefaultAsync().AsTask(lifetime.Token);
            if (radio is null) return;
            lock (watcherGate)
            {
                if (disposed || suspended || lidClosed || policy.Paused ||
                    !AutoConnectTrust.Verified(account.Snapshot) ||
                    Mode != AutoConnectMode.SameAccount || hasActiveSession()) return;
                watchedLeAddresses = new HashSet<ulong>(leAddresses);
                if (proximityWatcher is not null) return;
                var watcher = new BluetoothLEAdvertisementWatcher
                {
                    ScanningMode = BluetoothLEScanningMode.Passive,
                    AllowExtendedAdvertisements = radio.IsExtendedAdvertisingSupported
                };
                watcher.Received += OnBleReceived;
                watcher.Start();
                proximityWatcher = watcher;
            }
        }
        catch (Exception) { }
    }

    private void OnBleReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (disposed) return;
        bool knownPeer;
        lock (watcherGate) knownPeer = watchedLeAddresses.Contains(args.BluetoothAddress);
        bool linkedApproach = account.Observer.ObserveAdvertisement(args);
        bool huaweiSignal = knownPeer || linkedApproach ||
            args.Advertisement.ManufacturerData.Any(m => m.CompanyId == 0x027d) ||
            args.Advertisement.GetSectionsByType(0x16).Any(s => s.Data.Length is 22 or 25 or 26 or 15);
        if (!huaweiSignal) return;
        long now = Environment.TickCount64;
        long prev = Volatile.Read(ref lastProximityTriggerMs);
        if (now - prev < 5000) return;
        if (Interlocked.CompareExchange(ref lastProximityTriggerMs, now, prev) != prev) return;
        invokeUi(() =>
        {
            if (Mode == AutoConnectMode.SameAccount) RequestCheck(waking: linkedApproach, proximity: knownPeer);
        });
    }

    private void StopProximityWatcher()
    {
        BluetoothLEAdvertisementWatcher? watcher;
        lock (watcherGate)
        {
            watcher = proximityWatcher;
            proximityWatcher = null;
        }
        if (watcher is not null)
        {
            watcher.Received -= OnBleReceived;
            try { watcher.Stop(); } catch { }
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        account.Changed -= AccountChanged;
        account.Observer.Dispose();
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        try { NetworkInformation.NetworkStatusChanged -= OnNetworkStatusChanged; }
        catch (System.Runtime.InteropServices.COMException) { }
        CancelCheck();
        lifetime.Cancel();
        StopProximityWatcher();
        lifetime.Dispose();
    }
}
