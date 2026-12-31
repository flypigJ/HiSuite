using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace CommShare.Desktop;

// The shell keeps its native button and handles all pointer input. This
// click-through layered child of Shell_TrayWnd is pre-attached while the taskbar
// is in Band 1 so DWM automatically promotes it into Band 6 whenever
// ControlCenterWindow opens, and keeps it hidden unless the verified phone route
// is active.
internal sealed class ShellIndicator : IDisposable
{
    private readonly System.Windows.Forms.Timer refresh = new() { Interval = 250 };
    private readonly System.Windows.Forms.Timer appearance = new() { Interval = 30 };
    private (Rectangle Bounds, nint Tray) target;
    private bool sampling;
    private long fastUntil, nextSample;
    private Point lastCursor;
    private readonly Func<nint> findTray;
    private readonly Func<nint, Rectangle> findNetwork;
    private nint handle;
    private nint parentTray;
    private bool locating;
    private bool disposed;
    private bool popupFallback;
    private int transientEmptyCount;
    private (Color Top, Color Bottom) background;
    private SignalFrame frame;
    private SignalFrame rendered;

    internal bool Visible { get; private set; }
    internal Rectangle Bounds { get; private set; }

    internal ShellIndicator() : this(() => ShellLayout.FindWindow("Shell_TrayWnd", null), ShellLayout.FindNetwork) { }

    internal ShellIndicator(Func<nint> findTray, Func<nint, Rectangle> findNetwork)
    {
        this.findTray = findTray;
        this.findNetwork = findNetwork;
        refresh.Tick += (_, _) => Locate();
        appearance.Tick += (_, _) => RefreshAppearance();
        TryPreAttach();
    }

    internal void UpdateSignal(SignalFrame next)
    {
        frame = next;
        refresh.Enabled = frame.ShowOnTaskbar;
        if (refresh.Enabled) Locate();
        else
        {
            transientEmptyCount = 0;
            HideWindow();
            if (handle == 0 || popupFallback) TryPreAttach();
        }
    }

    private void TryPreAttach()
    {
        if (disposed) return;
        nint tray = findTray();
        if (tray != 0) TryEnsureChild(tray, Point.Empty, new Size(16, 16));
    }

    private bool TryEnsureChild(nint tray, Point clientPt, Size size)
    {
        if (handle != 0 && !popupFallback && parentTray == tray && IsWindow(handle)) return true;
        if (tray == 0) return false;
        if (GetWindowBand(tray, out uint band) && band != 1) return false;
        HideAndDestroy();
        // WS_CHILD | WS_CLIPSIBLINGS (0x44000000, initially hidden),
        // WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT (0x08080020).
        handle = CreateWindowExW(0x08080020, "Static", "", 0x44000000,
            clientPt.X, clientPt.Y, Math.Max(1, size.Width), Math.Max(1, size.Height),
            tray, 0, 0, 0);
        if (handle == 0)
        {
            parentTray = 0;
            return false;
        }
        parentTray = tray;
        popupFallback = false;
        return true;
    }

    private async void Locate()
    {
        if (locating || !frame.ShowOnTaskbar || disposed) return;
        locating = true;
        try
        {
            nint tray = findTray();
            var area = tray == 0 ? Rectangle.Empty : await Task.Run(() => findNetwork(tray));
            if (disposed || !frame.ShowOnTaskbar) return;
            if (tray == 0 || findTray() != tray)
            {
                transientEmptyCount = 0;
                HideWindow();
                HideAndDestroy();
                return;
            }
            if (!area.IsEmpty)
            {
                transientEmptyCount = 0;
                if (!ShellLayout.Hit(area, tray)) { HideWindow(); return; }
                target = (IconBounds(area), tray);
                appearance.Start();
                RefreshAppearance();
                return;
            }
            // Ride through brief single-frame XAML hover/state animations without blinking,
            // while hiding immediately if another window covers the taskbar.
            if (Visible && !Bounds.IsEmpty && transientEmptyCount < 3 && ShellLayout.Hit(Bounds, tray))
            {
                transientEmptyCount++;
                RefreshAppearance();
                return;
            }
            transientEmptyCount = 0;
            HideWindow();
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or Win32Exception or ArgumentException
            or UnauthorizedAccessException or InvalidCastException or InvalidComObjectException or NotSupportedException)
        {
            transientEmptyCount = 0;
            if (!disposed) HideWindow();
        }
        finally { locating = false; }
    }

    // The firmware glyph is wider than the native square. Grow into the
    // padding on both sides without moving the original Wi-Fi button center.
    internal static Rectangle IconBounds(Rectangle slot) =>
        Rectangle.Inflate(slot, (int)Math.Round(slot.Width * 3 / 16d), 0);

    // Explorer can animate the shared network/volume button while a UIA
    // lookup is still in flight. Reuse the verified slot for color changes.
    private async void RefreshAppearance()
    {
        if (sampling || disposed || !frame.ShowOnTaskbar || target.Tray == 0) return;
        var (area, tray) = target;
        long now = Environment.TickCount64;
        var cursor = Cursor.Position;
        if (cursor != lastCursor)
        {
            var group = Rectangle.Inflate(area, area.Width * 5, area.Height);
            if (group.Contains(cursor) || group.Contains(lastCursor)) fastUntil = now + 300;
            lastCursor = cursor;
        }
        if (now < nextSample && now >= fastUntil && Visible && Bounds == area && frame == rendered) return;
        sampling = true;
        try
        {
            if (!ShellLayout.Hit(area, tray)) { HideWindow(); return; }
            var sampled = await Task.Run(() => ReadBackground(area));
            if (disposed || (area, tray) != target || !frame.ShowOnTaskbar) return;
            if (!ShellLayout.Hit(area, tray)) { HideWindow(); return; }
            nextSample = now + 90;
            if (background != sampled) fastUntil = now + 300;
            Present(area, tray, sampled);
        }
        catch (Exception ex) when (ex is ExternalException or InvalidOperationException or ArgumentException)
        {
            if (!disposed) HideWindow();
        }
        finally { sampling = false; }
    }

    private static (Color Top, Color Bottom) ReadBackground(Rectangle area)
    {
        // Read both margins in a single screen transfer, away from the UI thread.
        using var strip = new Bitmap(1, area.Height + 2, PixelFormat.Format32bppRgb);
        using (var graphics = Graphics.FromImage(strip))
            graphics.CopyFromScreen(area.Left + area.Width / 2, area.Top - 1, 0, 0, strip.Size);
        return (strip.GetPixel(0, 0), strip.GetPixel(0, strip.Height - 1));
    }

    private void Present(Rectangle area, nint tray, (Color Top, Color Bottom) sampled)
    {
        bool needRepaint = Bounds != area || !Visible || frame != rendered || background != sampled;
        background = sampled;
        Point clientPt = new(area.X, area.Y);
        if (!ScreenToClient(tray, ref clientPt)) { HideWindow(); return; }

        if (handle == 0 || popupFallback || parentTray != tray || !IsWindow(handle))
        {
            if (TryEnsureChild(tray, clientPt, area.Size))
                needRepaint = true;
            else if (handle == 0 || !IsWindow(handle))
            {
                HideAndDestroy();
                // WS_POPUP fallback when CommShare started while taskbar was already in Band 6;
                // upgrades to WS_CHILD automatically on the first tick after Band returns to 1.
                handle = CreateWindowExW(0x080800A8, "Static", "", unchecked((int)0x80000000),
                    area.X, area.Y, area.Width, area.Height, 0, 0, 0, 0);
                if (handle == 0) { Visible = false; return; }
                parentTray = 0;
                popupFallback = true;
                needRepaint = true;
            }
        }

        if (!needRepaint) return;
        Point dst = popupFallback ? area.Location : clientPt;
        using var surface = new Bitmap(area.Width, area.Height, PixelFormat.Format32bppPArgb);
        using (var g = Graphics.FromImage(surface))
        {
            var brushBounds = new Rectangle(0, -1, area.Width, area.Height + 2);
            using var brush = new LinearGradientBrush(brushBounds, background.Top, background.Bottom, LinearGradientMode.Vertical);
            // Only mask the original square. The wider handset artwork
            // must composite on Explorer itself in the side margins.
            g.Clear(Color.Transparent);
            g.FillRectangle(brush, (area.Width - area.Height) / 2, 0, area.Height, area.Height);
            bool light = background.Top.GetBrightness() + background.Bottom.GetBrightness() > 1;
            SignalArtwork.Draw(g, new Rectangle(Point.Empty, area.Size), light ? Color.Black : Color.White,
                frame.Bars ?? 0, frame.Radio, frame.ShowOnTaskbar, frame.Activity, taskbar: true);
        }
        if (!PushLayeredBitmap(handle, surface, dst)) { HideWindow(); return; }
        rendered = frame;

        Bounds = area;
        Visible = SetWindowPos(handle, popupFallback ? -1 : 0, dst.X, dst.Y, area.Width, area.Height, 0x0050);
        if (!Visible) HideWindow();
    }

    private static bool PushLayeredBitmap(nint hwnd, Bitmap surface, Point dst)
    {
        nint screenDc = GetDC(0);
        if (screenDc == 0) return false;
        nint memDc = CreateCompatibleDC(screenDc);
        if (memDc == 0) { ReleaseDC(0, screenDc); return false; }
        nint hBmp = surface.GetHbitmap(Color.FromArgb(0));
        nint old = SelectObject(memDc, hBmp);
        try
        {
            var ptDst = new NativePoint { X = dst.X, Y = dst.Y };
            var sz = new NativeSize { Cx = surface.Width, Cy = surface.Height };
            var ptSrc = new NativePoint { X = 0, Y = 0 };
            var blend = new BlendFunction { Op = 0, Flags = 0, Alpha = 255, Format = 1 }; // AC_SRC_ALPHA
            return UpdateLayeredWindow(hwnd, screenDc, ref ptDst, ref sz, memDc, ref ptSrc, 0, ref blend, 2); // ULW_ALPHA
        }
        finally
        {
            SelectObject(memDc, old);
            DeleteObject(hBmp);
            DeleteDC(memDc);
            ReleaseDC(0, screenDc);
        }
    }

    private void HideWindow()
    {
        appearance.Stop();
        target = default;
        Visible = false;
        if (handle != 0 && IsWindow(handle)) ShowWindow(handle, 0);
    }

    private void HideAndDestroy()
    {
        Visible = false;
        parentTray = 0;
        popupFallback = false;
        if (handle != 0)
        {
            if (IsWindow(handle)) DestroyWindow(handle);
            handle = 0;
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        refresh.Dispose();
        HideAndDestroy();
        appearance.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)] private struct NativePoint { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct NativeSize { public int Cx, Cy; }
    [StructLayout(LayoutKind.Sequential, Pack = 1)] private struct BlendFunction { public byte Op, Flags, Alpha, Format; }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint CreateWindowExW(int exStyle, string cls, string title, int style,
        int x, int y, int w, int h, nint parent, nint menu, nint instance, nint param);
    [DllImport("user32.dll")] private static extern bool DestroyWindow(nint hwnd);
    [DllImport("user32.dll")] private static extern bool GetWindowBand(nint hwnd, out uint pdwBand);
    [DllImport("user32.dll")] private static extern bool UpdateLayeredWindow(nint hwnd, nint hdcDst, ref NativePoint pptDst,
        ref NativeSize psize, nint hdcSrc, ref NativePoint pptSrc, uint crKey, ref BlendFunction pblend, uint dwFlags);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(nint hwnd, nint after, int x, int y, int w, int h, int flags);
    [DllImport("user32.dll")] private static extern bool ShowWindow(nint hwnd, int cmdShow);
    [DllImport("user32.dll")] private static extern bool IsWindow(nint hwnd);
    [DllImport("user32.dll")] private static extern bool ScreenToClient(nint hwnd, ref Point pt);
    [DllImport("user32.dll")] private static extern nint GetDC(nint hwnd);
    [DllImport("user32.dll")] private static extern int ReleaseDC(nint hwnd, nint dc);
    [DllImport("gdi32.dll")] private static extern nint CreateCompatibleDC(nint hdc);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(nint hdc);
    [DllImport("gdi32.dll")] private static extern nint SelectObject(nint hdc, nint obj);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(nint obj);
}
