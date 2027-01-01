namespace CommShare.Desktop;

internal enum UplinkState { Disconnected, WifiPending, Online, Unknown }

internal static class OfflineCheck
{
    // Windows can briefly report the previous network on resume, or no route
    // at all while reconnecting. Require a fresh observation before starting.
    internal static async Task<bool> ConfirmAsync(bool waking, Func<CancellationToken, Task<UplinkState>> read,
        CancellationToken token, Func<int, CancellationToken, Task>? delay = null)
    {
        delay ??= Task.Delay;
        var state = await read(token);
        if (state == UplinkState.Unknown || (waking && state == UplinkState.Online))
        {
            await delay(1000, token);
            state = await read(token);
        }
        if (state == UplinkState.Disconnected)
        {
            await delay(800, token);
            state = await read(token);
            if (state == UplinkState.Disconnected) return true;
        }
        if (state != UplinkState.WifiPending) return false;
        await delay(4000, token);
        return await read(token) is UplinkState.Disconnected or UplinkState.WifiPending;
    }
}
