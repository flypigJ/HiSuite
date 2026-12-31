using CommShare.Desktop;
using System.Runtime.InteropServices;

namespace CommShare;

internal static partial class PopupChecks
{
    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(nint hwnd, nint after, int x, int y, int width, int height, uint flags);

    private static void CheckTrayMenu(string directory)
    {
        Directory.CreateDirectory(directory);
        using var menu = new TrayMenu();
        _ = menu.Handle;
        int D(int n) => menu.LogicalToDeviceUnits(n);
        var screen = Screen.PrimaryScreen!.WorkingArea;
        var point = new Point(screen.Left + screen.Width / 4 - D(96), screen.Top + screen.Height / 2 - D(115));
        void ShowMenu()
        {
            menu.Show(point);
            // The test has no foreground tray owner. Keep its own menu visible without stealing focus.
            const uint noSize = 1, noMove = 2, noActivate = 0x10;
            if (!SetWindowPos(menu.Handle, -1, 0, 0, 0, 0, noSize | noMove | noActivate))
                throw new Exception("Could not present the tray menu.");
            Pump(230);
        }
        Size? first = null;
        void Check(string name, PopupTheme theme)
        {
            menu.ApplyTheme(theme);
            ShowMenu();
            var items = menu.Items.OfType<ToolStripMenuItem>().ToArray();
            Console.WriteLine($"{name}: dpi={menu.DeviceDpi} size={menu.Size}");
            if (menu.DropShadowEnabled || items.Length != 7 || !menu.Visible || menu.Width < D(178) || menu.Width > D(210) ||
                menu.Height > D(250) || (first != null && first != menu.Size))
                throw new Exception("Tray menu dimensions changed or overflowed.");
            first = menu.Size;
            foreach (var row in items)
            {
                if (!menu.ClientRectangle.Contains(row.Bounds) || row.Height < D(28) ||
                    TextRenderer.MeasureText(row.Text, row.Font, Size.Empty, TextFormatFlags.NoPadding).Width > row.Width - D(64))
                    throw new Exception($"Clipped tray item: {row.Text} {row.Bounds}");
            }
            if (Application.HighDpiMode == HighDpiMode.PerMonitorV2)
                CaptureWindow(menu, Path.Combine(directory, name + ".png"));
        }

        menu.SetState(AutoConnectMode.SameAccount, paired: false, atLogin: false, rememberRoute: false);
        Check("unpaired-dark", PopupTheme.Dark);
        if (!menu.RememberRoute.Enabled || menu.RememberRoute.Checked || menu.RememberRoute.Text != "记住上次网络选择" ||
            menu.GetNextItem(menu.RememberRoute, ArrowDirection.Down) != menu.CheckUpdates)
            throw new Exception("Route memory must be optional and usable before pairing.");
        if (!menu.CheckUpdates.Enabled || menu.CheckUpdates.Text != "检查更新" ||
            menu.GetNextItem(menu.CheckUpdates, ArrowDirection.Down) != menu.Quit)
            throw new Exception("Checking for updates should be available before pairing, above Quit.");
        if (!menu.Account.Checked || menu.Offline.Enabled || menu.Login.Enabled ||
            menu.GetNextItem(menu.OpenPanel, ArrowDirection.Down) != menu.Account)
            throw new Exception("Unavailable options must be skipped when navigating.");
        menu.Close();
        menu.SetState(AutoConnectMode.Offline, paired: true, atLogin: true, rememberRoute: true);
        Check("paired-light", PopupTheme.Light);
        if (menu.Account.Checked || !menu.Offline.Checked || !menu.Login.Checked || !menu.RememberRoute.Checked ||
            menu.GetNextItem(menu.Login, ArrowDirection.Down) != menu.RememberRoute ||
            menu.Login.Text != "登录后自动启动") throw new Exception("Offline settings are inconsistent.");
        menu.Close();
        menu.SetState(AutoConnectMode.Off, paired: true, atLogin: false, rememberRoute: false);
        Check("paired-dark", PopupTheme.Dark);
        menu.Account.Select();
        Pump(80);
        if (Application.HighDpiMode == HighDpiMode.PerMonitorV2)
        {
            var path = Path.Combine(directory, "hover-dark.png");
            CaptureWindow(menu, path);
            using var pixels = new Bitmap(path);
            int mid = menu.Account.Bounds.Top + menu.Account.Height / 2;
            if (pixels.GetPixel(D(9), mid).ToArgb() != menu.BackColor.ToArgb() ||
                pixels.GetPixel(menu.Width - D(50), mid).ToArgb() != menu.BackColor.ToArgb())
                throw new Exception("Menu selection should change the label without painting a background.");
        }
        if (!menu.Account.Selected || menu.Login.Text != "登录后自动连接" || menu.Login.Checked ||
            !menu.Login.Enabled || !menu.Offline.Enabled || menu.Account.Checked || menu.Offline.Checked)
            throw new Exception("Unexpected disabled or checked setting.");
        int clicks = 0;
        menu.Account.Click += (_, _) => clicks++;
        menu.Account.PerformClick();
        if (clicks != 1) throw new Exception("The row must activate exactly once.");
        menu.Close();
        menu.SetState(AutoConnectMode.Offline, paired: false, atLogin: true, rememberRoute: true);
        if (!menu.Offline.Enabled || !menu.Login.Enabled)
            throw new Exception("Existing settings must remain possible to turn off.");
        menu.SetState(AutoConnectMode.Off, paired: true, atLogin: false, rememberRoute: true);
        var usage = menu.Items.OfType<ToolStripLabel>().Single();
        if (usage.Available) throw new Exception("No usage summary before the first session.");
        menu.SetUsage(new LinkUsage(13107200, 456130560), true);
        menu.ApplyTheme(PopupTheme.Dark);
        ShowMenu();
        if (!usage.Visible || !menu.ClientRectangle.Contains(usage.Bounds) || !menu.ClientRectangle.Contains(menu.Quit.Bounds) ||
            menu.GetNextItem(menu.OpenPanel, ArrowDirection.Down) != menu.Offline ||
            usage.AccessibleName != "本次流量 447.5 MB，上传 12.5 MB，下载 435 MB")
            throw new Exception($"Invalid menu summary: {usage.AccessibleName}, visible={usage.Visible}, row={usage.Bounds}, " +
                $"menu={menu.ClientRectangle}, quit={menu.Quit.Bounds}, next={menu.GetNextItem(menu.OpenPanel, ArrowDirection.Down)?.Text}.");
        if (Application.HighDpiMode == HighDpiMode.PerMonitorV2)
            CaptureWindow(menu, Path.Combine(directory, "usage-dark.png"));
        menu.SetUsage(new LinkUsage(256, 2048), false);
        if (usage.AccessibleName != "上次流量 2.25 KB，上传 256 B，下载 2 KB")
            throw new Exception("Incorrect last totals.");
        menu.Close();
        menu.SetUsage(null, false);
        if (usage.Available) throw new Exception("The previous phone's totals remained visible.");
        Console.WriteLine("Passed: tray menu size, disabled and checked states, keyboard selection and item activation.");
    }
}
