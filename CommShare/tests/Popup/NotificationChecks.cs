using Microsoft.Win32;
using Windows.UI.Notifications;
using static CommShare.Desktop.NetworkNotice;

namespace CommShare.Desktop;

internal static class NotificationChecks
{
    private static void CheckIconSizes()
    {
        foreach (int size in new[] { 32, 16, 20, 24, 28, 40, 48, 64, 128 })
        {
            using var icon = SignalArtwork.TrayIcon(new Size(size, size));
            using var image = icon.ToBitmap();
            var mark = Rectangle.Empty;
            for (int y = 0; y < size; y++)
            for (int x = 0; x < size; x++)
            {
                var pixel = image.GetPixel(x, y);
                // Halfway between the blue tile (red ~66) and white mark.
                if (pixel.A < 128 || pixel.R < 160) continue;
                var point = new Rectangle(x, y, 1, 1);
                mark = mark.IsEmpty ? point : Rectangle.Union(mark, point);
            }
            // Match the visual weight of neighbouring tray icons without
            // stretching the signal glyph or expanding the rounded tile.
            if (image.Size != new Size(size, size) || image.GetPixel(0, 0).A > 20 ||
                Math.Abs(mark.Width - Math.Round(size * .79)) > 1 ||
                Math.Abs(mark.Height - Math.Round(size * .76)) > 1 ||
                Math.Abs(mark.Left + mark.Right - size) > 2 || Math.Abs(mark.Top + mark.Bottom - size) > 2)
                throw new Exception($"Unexpected {size}px tray icon. Image={image.Size}, signal={mark}");
        }
        Console.WriteLine("Passed: centered app icon at all nine sizes.");
    }

    private static void CheckNotificationMark(Bitmap image, Color ink)
    {
        int visible = 0, clear = 0;
        for (int y = 0; y < image.Height; y++)
        for (int x = 0; x < image.Width; x++)
        {
            var pixel = image.GetPixel(x, y);
            if (pixel.A == 0) clear++;
            if (pixel.A < 240) continue;
            visible++;
            if (Math.Abs(pixel.R - ink.R) > 2 || Math.Abs(pixel.G - ink.G) > 2 || Math.Abs(pixel.B - ink.B) > 2)
                throw new Exception($"Unexpected notification tint at {x}, {y}: {pixel} vs {ink}.");
        }
        if (image.Size != new Size(64, 64) || visible < 310 || clear < 2250)
            throw new Exception("Expected a legible mark on transparent pixels.");
    }

    private static void CheckUpdateAction(ToastNotification toast)
    {
        const string page = "https://github.com/flypigJ/HiSuite/releases/tag/v1.3";
        var root = toast.Content.DocumentElement;
        if (root.GetAttribute("activationType") != "protocol" || root.GetAttribute("launch") != page ||
            root.SelectSingleNode("actions/action") is not Windows.Data.Xml.Dom.XmlElement button ||
            button.GetAttribute("content") != "查看发布页" || button.GetAttribute("activationType") != "protocol" ||
            button.GetAttribute("arguments") != page || !root.InnerText.Contains("HiSuite v1.3") ||
            !root.InnerText.Contains("HiSuite-Setup.exe"))
            throw new Exception("Update must open the exact release from both the notification and its button.");
    }

    internal static void Run(string directory, bool native)
    {
        CheckIconSizes();
        foreach (var ink in new[] {Color.White, Color.FromArgb(25, 25, 25)})
        {
            using var symbol = NetworkNotifications.NotificationIcon(ink);
            CheckNotificationMark(symbol, ink);
        }
        var state = new NetworkNoticeTracker();
        void Expect(NetworkNotice expected, string network, string reason, string preference = "auto")
        {
            var actual = state.Ready(network, preference, reason);
            if (actual != expected) throw new Exception($"Notification for {reason}: {actual}, expected {expected}");
        }
        state.Begin(SharingTrigger.Manual);
        Expect(None, "phone", "no-default");
        Expect(None, "phone", "manual-phone", "phone");
        state.Begin(SharingTrigger.Automatic);
        Expect(Connected, "wifi", "wifi-online");
        Expect(None, "wifi", "checking-wifi");
        Expect(None, "mixed", "wifi-limited");
        Expect(Fallback, "phone", "wifi-limited");
        Expect(None, "phone", "wifi-limited");
        Expect(None, "unknown", "system");
        Expect(None, "phone", "wifi-recovering");
        Expect(None, "phone", "wifi-limited");
        Expect(None, "wifi", "wifi-online");
        Expect(Fallback, "phone", "no-default");
        state.Begin(SharingTrigger.Retry);
        Expect(Connected, "phone", "no-default");
        Expect(None, "wifi", "wifi-online");
        state.Begin(SharingTrigger.Offline);
        Expect(Connected | Fallback, "phone", "no-default");
        Expect(None, "phone", "wifi-limited");
        if (!state.ShouldNotifyPhoneWifi()) throw new Exception("Missing initial phone Wi-Fi hint.");
        state.Begin(SharingTrigger.Offline);
        if (state.ShouldNotifyPhoneWifi()) throw new Exception("Repeated a hint on automatic retry.");
        state.Begin(SharingTrigger.Manual);
        if (!state.ShouldNotifyPhoneWifi()) throw new Exception("New manual attempt suppressed its hint.");
        var hint = NetworkNotifications.CreateToast(CheckPhoneWifi);
        if (hint.Tag != "phone-wifi" || !hint.Content.GetXml().Contains("请检查手机 Wi-Fi 是否已开启"))
            throw new Exception("Missing phone Wi-Fi guidance in the Windows notification.");
        Console.WriteLine("Passed: manual, auto-ready, actual fallback, recovery, retry and combined notifications.");
        var update = NetworkNotifications.CreateUpdateToast(UpdateChecks.Sample());
        CheckUpdateAction(update);
        if (!native) return;

        string id = "CommShare.Checks." + Guid.NewGuid().ToString("N");
        var toast = NetworkNotifications.CreateToast(Connected | Fallback);
        toast.SuppressPopup = true;
        update.SuppressPopup = true;
        try
        {
            var ink = NetworkNotifications.NotificationInk;
            var notifier = NetworkNotifications.CreateNotifier(id, directory, ink);
            toast.Activated += (_, _) => { };
            Exception? failure = null;
            toast.Failed += (_, args) => failure = args.ErrorCode;
            update.Failed += (_, args) => failure = args.ErrorCode;
            notifier.Show(toast);
            notifier.Show(update);
            for (int i = 0; i < 50; i++)
            {
                Application.DoEvents();
                Thread.Sleep(80);
                if (failure != null) throw failure;
                var history = ToastNotificationManager.History.GetHistory(id);
                var item = history.FirstOrDefault(t => t.Group == toast.Group && t.Tag == toast.Tag);
                var download = history.FirstOrDefault(t => t.Group == update.Group && t.Tag == update.Tag);
                if (item == null || download == null) continue;
                CheckUpdateAction(download);
                var xml = item.Content.GetXml();
                if (!xml.Contains(NetworkNotifications.Connected) || !xml.Contains(NetworkNotifications.Fallback))
                    throw new Exception("Unexpected notification text.");
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Classes\AppUserModelId\" + id);
                using var saved = new Bitmap((string)key!.GetValue("IconUri")!);
                CheckNotificationMark(saved, ink);
                Console.WriteLine("Passed: Windows retained both the network notice and the clickable release action.");
                return;
            }
            throw new Exception("Windows did not retain the test notification.");
        }
        finally
        {
            try { ToastNotificationManager.History.Clear(id); }
            finally { Registry.CurrentUser.DeleteSubKey(@"Software\Classes\AppUserModelId\" + id, false); }
        }
    }
}
