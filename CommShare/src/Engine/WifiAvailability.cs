using Windows.Devices.Radios;

internal static class WifiAvailability
{
    internal static bool AllOff(IEnumerable<RadioState> states)
    {
        var wifi = states.ToArray();
        return wifi.Length > 0 && wifi.All(state => state is RadioState.Off or RadioState.Disabled);
    }

    // Windows can keep the previous group's interface up briefly after the publisher stops.
    internal static async Task<bool> WaitForDirectReleaseAsync(Func<bool> busy, CancellationToken token)
    {
        for (int i = 0; i < 10; i++)
        {
            await Task.Delay(200, token);
            if (!busy()) return true;
        }
        return false;
    }

    internal static async Task<bool> IsOffAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var radios = await Radio.GetRadiosAsync().AsTask(timeout.Token);
            return AllOff(radios.Where(radio => radio.Kind == RadioKind.WiFi).Select(radio => radio.State));
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Runtime.InteropServices.COMException or OperationCanceledException)
        {
            return false;
        }
    }
}
