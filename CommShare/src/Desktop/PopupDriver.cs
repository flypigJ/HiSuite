using System.Globalization;

namespace CommShare.Desktop;

internal sealed record DriverText(string Title, string Purpose, string Source, string Confirm, string Cancel,
    string Downloading, string Setup, string Missing, string Cancelled, string Timeout, string Invalid, string Failed)
{
    internal const string Version = "1.90";
    internal static DriverText Current { get; } = For(CultureInfo.CurrentUICulture);

    internal static DriverText For(CultureInfo culture)
    {
        if (culture.TwoLetterISOLanguageName == "zh")
        {
            if (culture.Name.StartsWith("zh-Hant", StringComparison.OrdinalIgnoreCase) ||
                culture.Name is "zh-TW" or "zh-HK" or "zh-MO" or "zh-CHT")
                return new("安裝 Npcap 網路驅動程式", "通訊共享需要此驅動程式來處理 Wi-Fi 直連流量。",
                    $"將從 npcap.com 下載 {Version} 版。", "下載並安裝", "取消",
                    "正在下載 Npcap…", "請完成 Npcap 安裝", "未偵測到 Npcap，請重試", "已取消安裝",
                    "下載已取消或逾時，請重試", "安裝檔驗證失敗，請重新下載", "無法安裝 Npcap，請重試");
            return new("安装 Npcap 网络驱动", "通信共享需要此驱动来处理 Wi-Fi 直连流量。",
                $"将从 npcap.com 下载 {Version} 版。", "下载并安装", "取消",
                "正在下载 Npcap…", "请完成 Npcap 安装", "未检测到 Npcap，请重试", "已取消安装",
                "下载已取消或超时，请重试", "安装包校验失败，请重新下载", "无法安装 Npcap，请重试");
        }
        return new("Install the Npcap driver", "Npcap is required for Wi-Fi Direct sharing.",
            $"CommShare will download version {Version} from npcap.com.", "Download and install", "Cancel",
            "Downloading Npcap…", "Finish installing Npcap.", "Npcap not found. Try again.", "Installation cancelled.",
            "Download cancelled or timed out. Try again.", "Installer verification failed. Download again.",
            "Couldn’t install Npcap. Try again.");
    }

    internal TaskDialogPage CreatePage(out TaskDialogButton download)
    {
        download = new TaskDialogButton(Confirm);
        return new TaskDialogPage
        {
            Caption = "CommShare",
            Heading = Title,
            Text = Purpose + Environment.NewLine + Source,
            // Both buttons follow the same language even when the Windows
            // display language differs from the region or installed MUI.
            Buttons = { download, new TaskDialogButton(Cancel) },
            DefaultButton = download,
            AllowCancel = true,
            SizeToContent = true
        };
    }
}
