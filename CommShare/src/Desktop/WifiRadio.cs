using System.Runtime.InteropServices;
using Windows.Devices.Radios;

namespace CommShare.Desktop;

internal enum WifiReadiness { Unchanged, Enabled, Blocked }

// Called on the tray thread so Windows can request radio access. Foreground
// discovery and background reconnects can overlap, but only one can turn it on.
internal sealed class WifiRadio
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private long nextAccess;

    internal async Task<WifiReadiness> EnsureAsync(CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(6));
            var radios = await Radio.GetRadiosAsync().AsTask(timeout.Token);
            var wifi = radios.Where(r => r.Kind == RadioKind.WiFi).ToArray();
            return await EnableAsync(wifi.Select(r => r.State).ToArray(), async (index, ct) =>
            {
                if (Environment.TickCount64 < nextAccess) return false;
                var radio = wifi[index];
                if (await Radio.RequestAccessAsync().AsTask(ct) != RadioAccessStatus.Allowed)
                {
                    nextAccess = Environment.TickCount64 + 60000;
                    return false;
                }
                ct.ThrowIfCancellationRequested();
                if (radio.State == RadioState.On) return true;
                if (radio.State != RadioState.Off ||
                    await radio.SetStateAsync(RadioState.On).AsTask(ct) != RadioAccessStatus.Allowed) return false;
                // A successful request can precede the actual state change.
                for (int i = 0; i < 12 && radio.State == RadioState.Off; i++) await Task.Delay(150, ct);
                return radio.State == RadioState.On;
            }, timeout.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return WifiReadiness.Unchanged; }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            // Discovery still works over Bluetooth when radio enumeration is
            // unavailable. The engine checks again before it opens Wi-Fi Direct.
            return WifiReadiness.Unchanged;
        }
        finally { gate.Release(); }
    }

    internal static async Task<WifiReadiness> EnableAsync(RadioState[] wifi,
        Func<int, CancellationToken, Task<bool>> enable, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (wifi.Contains(RadioState.On)) return WifiReadiness.Unchanged;
        int index = Array.IndexOf(wifi, RadioState.Off);
        if (index < 0) return wifi.Length != 0 && wifi.All(s => s == RadioState.Disabled)
            ? WifiReadiness.Blocked : WifiReadiness.Unchanged;
        return await enable(index, token) ? WifiReadiness.Enabled : WifiReadiness.Blocked;
    }
}
