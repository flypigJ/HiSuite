using System.Globalization;
using System.Runtime.InteropServices;
using CommShare.Desktop;

namespace CommShare;

internal static partial class PopupChecks
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Frame { internal int Left, Top, Right, Bottom; }

    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(nint handle, int attribute, out Frame bounds, int size);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(nint handle, out Frame bounds);

    internal static void CaptureDialog(TaskDialog dialog, string path)
    {
        nint handle = dialog.Handle;
        // A standalone check has no foreground tray owner. Raise only our own dialog.
        const uint noSize = 1, noMove = 2, noActivate = 0x10;
        if (!SetWindowPos(handle, -1, 0, 0, 0, 0, noSize | noMove | noActivate))
            throw new Exception("Could not present the system dialog.");
        DwmFlush();
        // GetWindowRect includes the invisible resizing border.
        const int ExtendedFrameBounds = 9;
        if (!GetWindowRect(handle, out var window) ||
            DwmGetWindowAttribute(handle, ExtendedFrameBounds, out var frame, Marshal.SizeOf<Frame>()) != 0)
            throw new Exception("Unable to read the system dialog bounds.");
        var area = Rectangle.FromLTRB(frame.Left, frame.Top, frame.Right, frame.Bottom);
        if (!Screen.FromHandle(handle).Bounds.Contains(area)) throw new Exception("Dialog is off screen.");
        foreach (int x in new[] { area.Left + 20, area.Left + area.Width / 2, area.Right - 20 })
        foreach (int y in new[] { area.Top + 20, area.Top + area.Height / 2, area.Bottom - 20 })
            if (GetAncestor(WindowFromPoint(new Point(x, y)), 2) != handle)
                throw new Exception("The system dialog was obscured.");
        using var image = new Bitmap(area.Width, area.Height);
        using (var g = Graphics.FromImage(image))
            g.CopyFromScreen(area.Location, Point.Empty, area.Size);
        image.Save(path, System.Drawing.Imaging.ImageFormat.Png);
        Console.WriteLine($"{Path.GetFileName(path)}: visible={area.Size}, hidden margins={frame.Left-window.Left},{window.Right-frame.Right}");
    }

    // The harness contains the production TaskDialogPage but no downloader.
    private static void CheckDriverDialog(string directory)
    {
        Directory.CreateDirectory(directory);
        using var icon = SignalArtwork.TrayIcon(SystemInformation.SmallIconSize);
        using var owner = new Form
        {
            FormBorderStyle = FormBorderStyle.None, ShowInTaskbar = false, Icon = icon,
            StartPosition = FormStartPosition.CenterScreen, Opacity = 0
        };
        owner.Show();
        foreach (var (locale, confirm, cancel) in new[]
        {
            ("zh-CN", "下载并安装", "取消"), ("zh-TW", "下載並安裝", "取消"),
            ("en-US", "Download and install", "Cancel")
        })
        {
            var text = DriverText.For(CultureInfo.GetCultureInfo(locale));
            var page = text.CreatePage(out var button);
            if (page.Buttons.Count != 2 || page.Buttons[0] != button || button.Text != confirm ||
                page.Buttons[1].Text != cancel || !page.AllowCancel ||
                page.Text?.Split('\n') is not [_, var line] || !line.Contains("npcap.com") || !line.Contains(DriverText.Version))
                throw new Exception($"Unexpected Npcap dialog for {locale}.");
            using var timer = new System.Windows.Forms.Timer { Interval = 420 };
            Exception? failure = null;
            bool captured = false;
            page.Created += (_, _) => timer.Start();
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                if (page.BoundDialog is not { } dialog) return;
                try
                {
                    CaptureDialog(dialog, Path.Combine(directory, locale + ".png"));
                    captured = true;
                }
                catch (Exception ex) { failure = ex; }
                finally { dialog.Close(); }
            };
            var result = TaskDialog.ShowDialog(owner, page);
            if (failure != null) throw failure;
            if (result == button || !captured) throw new Exception("Canceled confirmation was not observed.");
        }
        if (DriverText.For(CultureInfo.GetCultureInfo("zh-HK")).Confirm != "下載並安裝" ||
            DriverText.For(CultureInfo.GetCultureInfo("it-IT")).Cancel != "Cancel")
            throw new Exception("Unexpected language fallback.");
        Console.WriteLine("Passed: native Windows dialog, two localized actions, cancellation and language fallback.");
    }
}
