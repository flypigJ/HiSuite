using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace HwCommShare.RawIp;

public sealed record PhoneInternetResult(NatCounters Nat, int HostResetsObserved, bool OwnedAdapterRemoved,
    bool AllReservationsReleased, bool StopRequested)
{
    public bool FullCommunicationSharingReady => false;
    public bool OtherInterfaceDnsChanged => false;
    public bool OtherInterfaceMetricsChanged => false;
}

/// <summary>A bounded foreground sharing lifetime with a normal IPv4 default route and interface-local DNS.</summary>
public static class PhoneInternetSession
{
    public static async Task<PhoneInternetResult> RunAsync(VerifiedRawLink link, string dll, string statusPath,
        string stopPath, CancellationToken cancellation, Action<object>? observe = null, Func<Guid, int?>? readWifiDirectRssi = null)
    {
        using var adapter = await Task.Run(() => WintunAdapter.Prepare(dll, internet: true), cancellation);
        return await RunPreparedAsync(link, Task.FromResult(adapter), statusPath, stopPath, cancellation, observe, readWifiDirectRssi);
    }

    internal static async Task<PhoneInternetResult> RunPreparedAsync(VerifiedRawLink link, Task<WintunAdapter> prepared,
        string statusPath, string stopPath, CancellationToken cancellation, Action<object>? observe,
        Func<Guid, int?>? readWifiDirectRssi, Action? ready = null, NpcapSession? preparedCapture = null,
        Func<Guid, bool>? restrictedWifi = null)
    {
        statusPath = Path.GetFullPath(statusPath); stopPath = Path.GetFullPath(stopPath);
        if (string.Equals(statusPath, stopPath, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Sharing stop path overlaps status.");
        if (File.Exists(stopPath)) throw new OperationCanceledException("The sharing session was stopped during startup.");
        WintunAdapter? tun = null; RawIpForwarder? forwarder = null; Task? pump = null;
        TunnelRoutes.P2pCompanionDefaultRoute? p2pDefault = null;
        bool removed = false, released = false, stopRequested = false;
        NatCounters counters = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        int resets = 0;
        string? terminalError = null;
        bool linkLost = false;
        var selection = new InternetSelection();
        string activeNetwork = "unknown";
        string routePreferenceText = "auto";
        bool wifiConnected = false;
        int? selectionError = null;
        int? wifiDirectRssi = null;
        string routePath = Path.ChangeExtension(stopPath, ".route");
        FileSystemWatcher? routeWatcher = null;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        void Status(string phase, string? error = null, bool bestEffort = false, NatCounters? sample = null)
        {
            var value = new { timeUtc = DateTimeOffset.UtcNow, phase, processId = Environment.ProcessId,
                interfaceIndex = tun?.InterfaceIndex, adapterId = tun?.Id, tunnelAddress = tun?.Address.ToString(),
                nat = sample ?? forwarder?.Counters ?? counters, hostResetsObserved = forwarder?.HostResetsObserved ?? resets,
                removed, released, stopRequested, linkLost, wifiDirectRssi, error, ipv4Only = true,
                activeNetwork, routePreference = routePreferenceText, wifiConnected, selectionReason = selection.Reason, selectionError, defaultRouteOnOwnedAdapter = tun?.DefaultMetric.HasValue == true && phase == "ready", otherInterfaceDnsChanged = false,
                otherInterfaceMetricsChanged = false, fullCommunicationSharingReady = false };
            Directory.CreateDirectory(Path.GetDirectoryName(statusPath)!);
            string json = JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });
            string temporary = statusPath + "." + Environment.ProcessId + ".tmp";
            Exception? lastWriteError = null;
            for (int attempt = 0; attempt < 6; attempt++)
            {
                try
                {
                    File.WriteAllText(temporary, json);
                    File.Move(temporary, statusPath, overwrite: true);
                    return;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    lastWriteError = ex;
                    Thread.Sleep(25 * (attempt + 1));
                }
            }
            try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
            if (!bestEffort && lastWriteError is not null) throw lastWriteError;
        }
        var changes = System.Threading.Channels.Channel.CreateBounded<bool>(1);
        void AddressChanged(object? sender, EventArgs e) => changes.Writer.TryWrite(true);
        void AvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => changes.Writer.TryWrite(true);
        try
        {
            link.EnsureOwned();
            tun = await prepared;
            using (var startup = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                startup.CancelAfter(TimeSpan.FromSeconds(15));
                while (!tun.IsReady()) { link.EnsureOwned(); await Task.Delay(15, startup.Token); }
            }
            cancellation.ThrowIfCancellationRequested();
            if (File.Exists(stopPath)) throw new OperationCanceledException("Sharing stopped during startup.");
            link.EnsureOwned();
            var ownedCapture = preparedCapture;
            preparedCapture = null;
            try
            {
                forwarder = new(link, tun, existingCapture: ownedCapture);
                ownedCapture = null;
            }
            finally { ownedCapture?.Dispose(); }
            pump = forwarder.PumpAsync(stop.Token);
            p2pDefault = new TunnelRoutes.P2pCompanionDefaultRoute(link.InterfaceId, link.Peer);
            NetworkChange.NetworkAddressChanged += AddressChanged;
            NetworkChange.NetworkAvailabilityChanged += AvailabilityChanged;
            try
            {
                string routeDir = Path.GetDirectoryName(routePath)!;
                Directory.CreateDirectory(routeDir);
                routeWatcher = new FileSystemWatcher(routeDir, Path.GetFileName(routePath))
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                    EnableRaisingEvents = true
                };
                void OnRouteFile(object _, FileSystemEventArgs __) => changes.Writer.TryWrite(true);
                routeWatcher.Created += OnRouteFile;
                routeWatcher.Changed += OnRouteFile;
                routeWatcher.Renamed += OnRouteFile;
                routeWatcher.Deleted += OnRouteFile;
            }
            catch { }
            bool initialized = false;
            long nextSelection = 0, nextSample = 0, nextHeartbeat = 0;
            bool settleRecheck = false, previouslyActive = false;
            while (!File.Exists(stopPath))
            {
                cancellation.ThrowIfCancellationRequested();
                if (pump.IsCompleted) await pump;
                bool selected = Environment.TickCount64 >= nextSelection;
                if (selected)
                {
                    try
                    {
                        var pref = ReadRoutePreference(routePath);
                        var snapshot = InternetSelection.Inspect(link.InterfaceId, tun.InterfaceIndex, restrictedWifi, pref);
                        // A network refresh can outlive a click. Never apply
                        // the old mode or clear a newer choice on Wi-Fi loss.
                        if (ReadRoutePreference(routePath) != pref) continue;
                        wifiConnected = snapshot.Wifi.Count > 0;
                        if (pref == RoutePreference.Wifi && !wifiConnected)
                        {
                            pref = RoutePreference.Auto;
                            try { if (File.Exists(routePath)) File.Delete(routePath); } catch { }
                        }
                        routePreferenceText = pref switch
                        {
                            RoutePreference.Phone => "phone",
                            RoutePreference.Wifi => "wifi",
                            _ => "auto"
                        };
                        bool hasProxyTun = snapshot.ProxyTuns.Count > 0;
                        uint? desiredMetric = selection.DefaultMetric(snapshot.Alternative, Environment.TickCount64, pref, wifiConnected);
                        uint? tunRouteMetric = hasProxyTun && desiredMetric == 0u ? 5u : desiredMetric;
                        tun.SetDefault(tunRouteMetric);
                        p2pDefault.Sync(desiredMetric, hasProxyTun);
                        activeNetwork = InternetSelection.Exit(tun.InterfaceIndex, snapshot.Wifi, snapshot.ProxyTuns, p2pDefault.InterfaceIndex);
                        tun.UsePhoneDns(link.Dns, activeNetwork == "phone" ||
                            (tun.DefaultMetric.HasValue && activeNetwork is "unknown" && snapshot.Alternative == AlternativeInternet.None));
                        selectionError = null;
                    }
                    catch (Exception error) when (initialized && error is System.ComponentModel.Win32Exception or
                        System.Runtime.InteropServices.COMException or System.Net.NetworkInformation.NetworkInformationException)
                    {
                        selectionError = error.HResult;
                        activeNetwork = "unknown";
                    }
                    if (!initialized)
                    {
                        ready?.Invoke();
                        observe?.Invoke(new { kind = "PhoneInternetReady", interfaceIndex = tun.InterfaceIndex, ipv4Only = true });
                        initialized = true;
                    }
                    long interval = settleRecheck ? 400 : selection.Reason is "checking-wifi" or "wifi-recovering" ? 1000 : 2000;
                    settleRecheck = false;
                    nextSelection = Environment.TickCount64 + interval;
                }
                if (Environment.TickCount64 >= nextSample)
                {
                    wifiDirectRssi = readWifiDirectRssi?.Invoke(link.InterfaceId);
                    nextSample = Environment.TickCount64 + 5000;
                }
                // Observe data in shorter intervals without polling routes or
                // rewriting the status file at that rate on an idle connection.
                var current = forwarder.Counters;
                bool active = activeNetwork == "phone" && (current.OutboundPayloadBytes != counters.OutboundPayloadBytes ||
                    current.InboundPayloadBytes != counters.InboundPayloadBytes);
                if (selected || active || previouslyActive || Environment.TickCount64 >= nextHeartbeat)
                {
                    Status("ready", bestEffort: true, sample: current);
                    nextHeartbeat = Environment.TickCount64 + 1000;
                    previouslyActive = active;
                    counters = current;
                }
                using var wake = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                int waitMs = Math.Clamp((int)(Math.Min(nextSelection, nextHeartbeat) - Environment.TickCount64),
                    100, activeNetwork == "phone" ? 320 : 1000);
                wake.CancelAfter(waitMs);
                try
                {
                    await changes.Reader.ReadAsync(wake.Token);
                    nextSelection = 0;
                    settleRecheck = true;
                }
                catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { }
            }
            stopRequested = true;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception error)
        {
            linkLost = error is WifiDirectDisconnectedException;
            terminalError = error.GetType().Name + ": " + error.Message;
            Status("failed", terminalError, bestEffort: true);
            throw;
        }
        finally
        {
            NetworkChange.NetworkAddressChanged -= AddressChanged;
            NetworkChange.NetworkAvailabilityChanged -= AvailabilityChanged;
            routeWatcher?.Dispose();
            try { if (File.Exists(routePath)) File.Delete(routePath); } catch { }
            p2pDefault?.Dispose();
            stop.Cancel();
            Exception? pumpError = null;
            if (pump is not null)
            {
                try { await pump; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                catch (Exception error) { pumpError = error; }
            }
            if (forwarder is not null)
            {
                counters = forwarder.Counters; resets = forwarder.HostResetsObserved;
                released = forwarder.DisposeAndVerifyPortRelease();
            }
            preparedCapture?.Dispose();
            if (tun is not null)
            {
                tun.Dispose();
                // PnP removal exceeded three seconds after the longer browsing run.
                for (int i = 0; i < 600 && tun.StillPresent(); i++) await Task.Delay(25);
                removed = !tun.StillPresent();
            }
            terminalError ??= pumpError?.GetType().Name;
            linkLost |= pumpError is WifiDirectDisconnectedException;
            if (tun is not null && !removed) terminalError ??= "Owned adapter cleanup failed.";
            if (forwarder is not null && !released) terminalError ??= "Port release verification failed.";
            Status(terminalError is null ? "stopped" : "failed", terminalError, bestEffort: true);
            observe?.Invoke(new { kind = "PhoneInternetStopped", removed, released, counters, hostResets = resets });
            if (tun is not null && !removed) throw new IOException("Owned Internet adapter was not removed.");
            if (pumpError is not null) throw new IOException("Phone Internet forwarding failed.", pumpError);
        }
        return new(counters, resets, removed, released, stopRequested);
    }

    private static RoutePreference ReadRoutePreference(string path)
    {
        if (!File.Exists(path)) return RoutePreference.Auto;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd().Trim().ToLowerInvariant() switch
            {
                "phone" => RoutePreference.Phone,
                "wifi" => RoutePreference.Wifi,
                _ => RoutePreference.Auto
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return RoutePreference.Auto;
        }
    }
}
