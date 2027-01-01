using System.Security.Principal;
using NearbyShare;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;

namespace CleanShare.LiveProbe;

public enum RadioBackendKind
{
    Auto,
    IntelExtended,
    IntelLegacy,
    WinRtExtended,
    WinRtCombined,
    WinRtLegacy,
}

public sealed record RadioBackendProbe(
    bool HasBluetoothAdapter,
    bool IsExtendedAdvertisingSupported,
    bool IsIntelRadio,
    bool IsAdministrator,
    RadioBackendKind RecommendedBackend,
    string Summary);

internal static class RadioBackendSelector
{
    public static bool IsCurrentProcessAdmin()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static RadioBackendKind SelectBackend(
        RadioBackendKind requested,
        bool isIntel,
        bool isAdmin,
        bool supportsExtendedAdv)
    {
        if (requested != RadioBackendKind.Auto)
            return requested;
        if (isIntel && isAdmin)
            return RadioBackendKind.IntelExtended;
        if (supportsExtendedAdv)
            return RadioBackendKind.WinRtExtended;
        return RadioBackendKind.WinRtCombined;
    }

    public static RadioBackendKind Parse(string name) => name.ToLowerInvariant() switch
    {
        "auto" => RadioBackendKind.Auto,
        "intel-extended" => RadioBackendKind.IntelExtended,
        "intel" => RadioBackendKind.IntelLegacy,
        "winrt-extended" => RadioBackendKind.WinRtExtended,
        "winrt-combined" => RadioBackendKind.WinRtCombined,
        "winrt" => RadioBackendKind.WinRtLegacy,
        _ => throw new ArgumentException($"不支持的广播后端：{name}")
    };

    public static string ToWireName(RadioBackendKind kind) => kind switch
    {
        RadioBackendKind.Auto => "auto",
        RadioBackendKind.IntelExtended => "intel-extended",
        RadioBackendKind.IntelLegacy => "intel",
        RadioBackendKind.WinRtExtended => "winrt-extended",
        RadioBackendKind.WinRtCombined => "winrt-combined",
        RadioBackendKind.WinRtLegacy => "winrt",
        _ => "auto"
    };

    public static async Task<RadioBackendProbe> ProbeAsync(CancellationToken token = default)
    {
        bool isAdmin = IsCurrentProcessAdmin();
        var adapter = await BluetoothAdapter.GetDefaultAsync().AsTask(token);
        if (adapter == null)
        {
            return new RadioBackendProbe(false, false, false, isAdmin, RadioBackendKind.WinRtCombined, "未检测到蓝牙适配器");
        }

        bool extAdv = adapter.IsExtendedAdvertisingSupported;
        bool isIntel = false;
        try
        {
            var radioInfo = IntelAdvertisement.ProbeRadio();
            isIntel = radioInfo.ToString()?.Contains("Intel", StringComparison.OrdinalIgnoreCase) == true;
        }
        catch
        {
            isIntel = false;
        }

        var recommended = SelectBackend(RadioBackendKind.Auto, isIntel, isAdmin, extAdv);
        string summary = recommended switch
        {
            RadioBackendKind.IntelExtended => "Intel 扩展广播（完整可见）",
            RadioBackendKind.WinRtExtended when isIntel && !isAdmin => "Windows 原生扩展广播（免管理员模式，可按需启用 Intel 增强广播）",
            RadioBackendKind.WinRtExtended => "Windows 原生扩展广播（非 Intel 蓝牙兼容模式）",
            _ => "Windows 传统组合广播（兼容模式）"
        };

        return new RadioBackendProbe(true, extAdv, isIntel, isAdmin, recommended, summary);
    }
}

/// <summary>
/// Non-admin / non-Intel WinRT BLE extended advertisement fallback publisher.
/// Uses Windows 10/11 standard <see cref="BluetoothLEAdvertisementPublisher.UseExtendedAdvertisement"/>
/// to pack Huawei 0x027D discovery + public-key hash records without raw Intel HCI IOCTL privileges.
/// </summary>
internal sealed class WinRtExtendedAdvertisement : IDisposable
{
    private readonly BluetoothLEAdvertisementPublisher primary = new();
    private readonly BluetoothLEAdvertisementPublisher secondary = new();
    private bool started;
    public event Action<string>? Status;

    public bool Started =>
        primary.Status == BluetoothLEAdvertisementPublisherStatus.Started ||
        secondary.Status == BluetoothLEAdvertisementPublisherStatus.Started;

    public string AdvertisementStatus => $"{primary.Status}/{secondary.Status}";

    public WinRtExtendedAdvertisement(byte[] mac, byte[] spki, string displayName)
    {
        primary.UseExtendedAdvertisement = true;
        primary.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(
            DiscoveryCodec.CompanyId,
            GattTransport.Buffer(ShareAdvertisement.DiscoveryPayload(mac))));
        primary.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(
            DiscoveryCodec.CompanyId,
            GattTransport.Buffer(ShareAdvertisement.SecurePayload(spki, 0x1e))));
        byte[] fe35 = [0x35, 0xfe, .. ShareAdvertisement.ScanResponsePayload(displayName)];
        primary.Advertisement.DataSections.Add(new BluetoothLEAdvertisementDataSection(0x16, GattTransport.Buffer(fe35)));

        secondary.UseExtendedAdvertisement = true;
        secondary.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(
            DiscoveryCodec.CompanyId,
            GattTransport.Buffer(ShareAdvertisement.SecurePayload(spki, 0x1f))));

        primary.StatusChanged += OnPrimaryStatus;
        secondary.StatusChanged += OnSecondaryStatus;
    }

    private void OnPrimaryStatus(BluetoothLEAdvertisementPublisher _, BluetoothLEAdvertisementPublisherStatusChangedEventArgs e)
        => Status?.Invoke($"WinRT 扩展主广播：{e.Status} / {e.Error}");

    private void OnSecondaryStatus(BluetoothLEAdvertisementPublisher _, BluetoothLEAdvertisementPublisherStatusChangedEventArgs e)
        => Status?.Invoke($"WinRT 扩展副广播：{e.Status} / {e.Error}");

    public void Start()
    {
        try
        {
            primary.Start();
            secondary.Start();
            started = true;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        primary.StatusChanged -= OnPrimaryStatus;
        secondary.StatusChanged -= OnSecondaryStatus;
        if (started)
        {
            try { primary.Stop(); } catch { }
            try { secondary.Stop(); } catch { }
            started = false;
        }
    }
}
