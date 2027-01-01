using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;
using HmsDiscovery;

namespace CommShare.Desktop;

internal sealed record NearbyDevice(string Name, string Address)
{
    public bool AccountCandidate { get; init; }
    public override string ToString() => AccountCandidate ? $"[同账号] {Name}" : Name;
}

internal interface IPhoneDiscovery : IDisposable
{
    void SeedAccountCandidate(NearbyDevice? candidate);
    void Start();
    void Stop();
    (NearbyDevice[] Devices, bool Searching, bool Failed) Snapshot();
}

internal sealed class PhoneDiscovery(AutoConnectTrust? account = null) : IPhoneDiscovery
{
    private const string AddressProperty = "System.Devices.Aep.DeviceAddress";
    private const string PresentProperty = "System.Devices.Aep.IsPresent";
    private const string ClassProperty = "System.Devices.Aep.Bluetooth.Cod.Major";
    private const string ManufacturerProperty = "System.Devices.Aep.Manufacturer";
    private const string ModelProperty = "System.Devices.Aep.ModelName";
    private static readonly Regex HuaweiBrand = new(
        @"(?:\bHuawei\b|华为)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex HonorBrand = new(
        @"(?:\bHonor\b|荣耀)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex PhoneFamily = new(
        @"(?<![A-Za-z0-9])(?:Mate\s*(?:\d{1,3}|X\d{0,2})|Pura\s*(?:\d{1,3}|X\d{0,2})|nova\s*(?:\d{1,3}|Flip)|Pocket\s*(?:\d{1,2}|S)|畅享\s*(?:\d{1,3}|Z))(?![A-Za-z0-9])|\A(?:Huawei[\s\u00B7-]+|华为\s*)?P\s*\d{1,3}(?![A-Za-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private readonly object gate = new();
    private readonly Dictionary<string, DeviceInformation> observed = new();
    private readonly HashSet<DeviceWatcher> watchers = [];
    private long startedAt;
    private bool failed;
    private CancellationTokenSource? scanning;
    private AccountMatches? matches;
    private NearbyDevice? preDiscoveredAccountPhone;
    private int accountRevision;

    // Keep the ordinary Windows watchers and their results when HMS fails.
    internal void InvalidateAccount(bool cancelScan = true)
    {
        lock (gate)
        {
            if (cancelScan) accountRevision++;
            preDiscoveredAccountPhone = null;
            matches = null;
        }
    }

    public void SeedAccountCandidate(NearbyDevice? candidate)
    {
        lock (gate) preDiscoveredAccountPhone = candidate;
    }

    public void Start()
    {
        Stop();
        var limit = new CancellationTokenSource(TimeSpan.FromSeconds(28));
        var token = limit.Token;
        lock (gate)
        {
            observed.Clear();
            matches = null;
            preDiscoveredAccountPhone = null;
            scanning = limit;
            failed = false;
            startedAt = Stopwatch.GetTimestamp();
        }
        // Windows requests active BR/EDR inquiry only in its unpaired selector.
        StartWatcher(paired: true);
        StartWatcher(paired: false);
        _ = ScanAccountsAsync(limit, token, accountRevision);
    }

    private async Task ScanAccountsAsync(CancellationTokenSource limit, CancellationToken token, int revision)
    {
        try
        {
            if (account != null && !await account.CheckAsync(token)) return;
            var result = await AccountScan.WatchAsync(
                TimeSpan.FromSeconds(24),
                progress =>
                {
                    lock (gate)
                        if (scanning == limit && revision == accountRevision && !token.IsCancellationRequested)
                            matches = progress;
                },
                invitePairedPhones: true, token: token);
            lock (gate)
                if (scanning == limit && revision == accountRevision && !token.IsCancellationRequested)
                    matches = result;
        }
        catch (Exception ex)
        {
            lock (gate)
            {
                if (scanning != limit || revision != accountRevision) return;
                matches = null;
                preDiscoveredAccountPhone = null;
            }
            if (ex is HmsAccountException && !token.IsCancellationRequested) account?.ReportFailure(ex);
        }
    }

    private void StartWatcher(bool paired)
    {
        try
        {
            var watcher = DeviceInformation.CreateWatcher(BluetoothDevice.GetDeviceSelectorFromPairingState(paired),
                [AddressProperty, PresentProperty, ClassProperty, ManufacturerProperty, ModelProperty],
                DeviceInformationKind.AssociationEndpoint);
            watcher.Added += Added;
            watcher.Updated += Updated;
            watcher.Removed += Removed;
            watcher.Stopped += Stopped;
            lock (gate) watchers.Add(watcher);
            watcher.Start();
        }
        catch (Exception error) when (error is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            lock (gate) failed = true;
        }
    }

    public (NearbyDevice[] Devices, bool Searching, bool Failed) Snapshot()
    {
        if (scanning != null && Stopwatch.GetElapsedTime(startedAt) >= TimeSpan.FromSeconds(30)) Stop();
        lock (gate)
        {
            var observedDevices = observed.Values
                .Where(item => item.Properties.GetValueOrDefault(PresentProperty) is not false)
                .Select(item => Candidate(item.Name, item.Properties.GetValueOrDefault(AddressProperty),
                    item.Properties.GetValueOrDefault(ClassProperty), item.Properties.GetValueOrDefault(ManufacturerProperty) as string,
                    item.Properties.GetValueOrDefault(ModelProperty) as string))
                .OfType<NearbyDevice>();
            if (preDiscoveredAccountPhone is { } seededPhone)
                observedDevices = observedDevices.Prepend(seededPhone);
            var devices = observedDevices
                .DistinctBy(device => device.Address)
                .Select(device =>
                    matches?.IsPairedPhone(ulong.Parse(device.Address.Replace(":", ""),
                        NumberStyles.HexNumber, CultureInfo.InvariantCulture)) == true ||
                    (preDiscoveredAccountPhone is { AccountCandidate: true } seeded &&
                        string.Equals(seeded.Address, device.Address, StringComparison.OrdinalIgnoreCase))
                    ? device with { AccountCandidate = true } : device)
                .OrderByDescending(device => device.AccountCandidate)
                .ThenBy(device => device.Name, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(device => device.Address, StringComparer.Ordinal)
                .ToArray();
            bool searching = watchers.Any(watcher => watcher.Status is DeviceWatcherStatus.Started
                or DeviceWatcherStatus.EnumerationCompleted);
            return (devices, searching, failed && !searching);
        }
    }

    internal static NearbyDevice? Candidate(string? name, object? address, object? major, string? manufacturer, string? model)
    {
        if (string.IsNullOrWhiteSpace(name) || address is not string value) return null;
        uint deviceClass = major switch
        {
            byte b => b,
            ushort s => s,
            uint u => u,
            int i when i >= 0 => (uint)i,
            _ => 0
        };
        bool phone = deviceClass == (uint)BluetoothMajorClass.Phone;
        if (!phone && deviceClass is not (0 or 31)) return null;
        if (!string.IsNullOrWhiteSpace(manufacturer) ? !HuaweiBrand.IsMatch(manufacturer) : HonorBrand.IsMatch(name))
            return null;
        // Windows often supplies only the phone class and a user-chosen name.
        // Model text is a fallback for unclassified devices, never proof of account ownership.
        if (!phone && !PhoneFamily.IsMatch(name.Trim()) && !PhoneFamily.IsMatch(model?.Trim() ?? ""))
            return null;
        string compact = value.Replace(":", "").Replace("-", "");
        if (compact.Length != 12 || !ulong.TryParse(compact, NumberStyles.AllowHexSpecifier,
            CultureInfo.InvariantCulture, out ulong parsed) || parsed is 0 or 0xFFFFFFFFFFFFUL) return null;
        string hex = parsed.ToString("X12", CultureInfo.InvariantCulture);
        string formatted = string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
        return new NearbyDevice(name.Replace('\u00B7', ' ').Trim(), formatted);
    }

    public void Stop()
    {
        DeviceWatcher[] previous;
        CancellationTokenSource? limit;
        lock (gate)
        {
            limit = scanning;
            scanning = null;
            matches = null;
            preDiscoveredAccountPhone = null;
            previous = watchers.ToArray();
            watchers.Clear();
        }
        limit?.Cancel();
        limit?.Dispose();
        foreach (var watcher in previous)
        {
            watcher.Added -= Added;
            watcher.Updated -= Updated;
            watcher.Removed -= Removed;
            watcher.Stopped -= Stopped;
            if (watcher.Status is DeviceWatcherStatus.Started or DeviceWatcherStatus.EnumerationCompleted)
            {
                try { watcher.Stop(); }
                catch (Exception error) when (error is COMException or InvalidOperationException) { }
            }
        }
    }

    private void Added(DeviceWatcher sender, DeviceInformation item)
    {
        lock (gate) { if (watchers.Contains(sender)) observed[item.Id] = item; }
    }

    private void Updated(DeviceWatcher sender, DeviceInformationUpdate update)
    {
        lock (gate)
        {
            if (watchers.Contains(sender) && observed.TryGetValue(update.Id, out var item)) item.Update(update);
        }
    }

    private void Removed(DeviceWatcher sender, DeviceInformationUpdate update)
    {
        lock (gate) { if (watchers.Contains(sender)) observed.Remove(update.Id); }
    }

    private void Stopped(DeviceWatcher sender, object args)
    {
        lock (gate) { if (watchers.Contains(sender) && sender.Status == DeviceWatcherStatus.Aborted) failed = true; }
    }

    public void Dispose() => Stop();
}
