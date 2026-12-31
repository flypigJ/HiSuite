using System.Text.Json;
using HwCommShare.Independent;

namespace CommShare.Desktop;

internal sealed class CommShareSettings
{
    private static string SettingsPath => Path.Combine(ProductStorage.Root, "settings.json");

    internal AutoConnectMode ConnectionMode { get; private set; }
    // null disables the option. "auto" is an explicit choice, even when the phone carries traffic.
    internal string? RememberedRoute { get; private set; }

    internal CommShareSettings()
    {
        JsonElement? json;
        try { json = ProductStorage.ReadJson(SettingsPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { json = null; }
        ConnectionMode = ReadMode(json);
        if (json is { ValueKind: JsonValueKind.Object } root &&
            root.TryGetProperty("rememberedRoute", out var saved) && saved.ValueKind == JsonValueKind.String)
        {
            string? route = saved.GetString();
            if (IsRoute(route)) RememberedRoute = route;
        }
    }

    internal static AutoConnectMode ReadMode(JsonElement? json)
    {
        if (json is { ValueKind: JsonValueKind.Object } root)
        {
            if (root.TryGetProperty("autoConnectWhenOffline", out var offline) && offline.ValueKind == JsonValueKind.True)
                return AutoConnectMode.Offline;
            if (root.TryGetProperty("autoConnectSameAccount", out var account) && account.ValueKind == JsonValueKind.False)
                return AutoConnectMode.Off;
        }
        return AutoConnectMode.SameAccount;
    }

    internal bool TrySetMode(AutoConnectMode mode) => TrySave(mode, RememberedRoute);

    private static bool IsRoute(string? route) => route is "auto" or "wifi" or "phone";

    internal bool TrySetRememberedRoute(string? route) =>
        (route == null || IsRoute(route)) && TrySave(ConnectionMode, route);

    private bool TrySave(AutoConnectMode mode, string? route)
    {
        if (ConnectionMode == mode && RememberedRoute == route) return true;
        try
        {
            ProductStorage.WriteJson(SettingsPath, new
            {
                autoConnectSameAccount = mode == AutoConnectMode.SameAccount,
                autoConnectWhenOffline = mode == AutoConnectMode.Offline,
                rememberedRoute = route
            });
            ConnectionMode = mode;
            RememberedRoute = route;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}
