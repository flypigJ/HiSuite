using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace CommShare.Desktop;

// Normal painting and native child hit targets resume once the window reaches
// the new layout. During the resize Windows receives one complete frame per tick.
internal sealed class PopupResizeSurface : Control
{
    private const int ExStyle = -20, Layered = 0x80000;
    private Bitmap? page;
    private int footer, gap;
    private Rectangle avatar;
    private Color border;
    internal int StartHeight { get; private set; }
    internal float DurationMs { get; private set; }
    internal bool Running => page != null;

    internal PopupResizeSurface()
    {
        Visible = TabStop = false;
        Dock = DockStyle.Fill;
        SetStyle(ControlStyles.Opaque, true);
    }

    internal bool Begin(Control content, int actionsHeight, int gapTop, Rectangle phone, Color edge)
    {
        if (Parent is not Form host || !host.IsHandleCreated || content.Height <= actionsHeight ||
            host.Height <= actionsHeight || content.Width != host.Width) return false;

        var style = GetWindowLong(host.Handle, ExStyle);
        // Never take over a window still using the native opacity animation.
        if (!Running && (style & Layered) != 0) return false;
        var next = new Bitmap(content.Width, content.Height, PixelFormat.Format32bppRgb);
        try { content.DrawToBitmap(next, content.ClientRectangle); }
        catch { next.Dispose(); throw; }

        StartHeight = host.Height;
        int distance = Math.Abs(StartHeight - next.Height);
        DurationMs = Math.Clamp(170 + distance * 96f / host.DeviceDpi * .65f, 180, 240);
        footer = actionsHeight;
        gap = Math.Clamp(gapTop, 0, content.Height - footer);
        avatar = phone.Bottom <= gap && distance <= phone.Height + content.Padding.Top ? phone : Rectangle.Empty;
        border = edge;
        BackColor = content.BackColor;
        page?.Dispose();
        page = next;
        if ((style & Layered) == 0) SetWindowLong(host.Handle, ExStyle, style | Layered);
        if (!Present(host.Bounds))
        {
            Finish();
            return false;
        }
        // Keep input away from real controls until their bounds match the frame.
        BringToFront();
        Show();
        return true;
    }

    internal bool Present(Rectangle bounds)
    {
        if (page == null || Parent is not { IsHandleCreated: true } host ||
            bounds.Width != page.Width || bounds.Height <= footer) return false;
        using var frame = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppPArgb);
        using (var g = Graphics.FromImage(frame))
        {
            g.Clear(BackColor);
            int extra = bounds.Height - page.Height;
            // Pin the actions to the tray and fit the new layout at its natural
            // scale. Never splice a strip of the previous page into the new one.
            int bottomStart = gap + extra;
            if (!avatar.IsEmpty && extra < 0)
            {
                // On disconnect, make room for the phone above the name. The
                // labels, whole network card and buttons travel as one piece.
                int side = avatar.Height + extra;
                int offset = Math.Min(0, side);
                g.SetClip(new Rectangle(0, 0, bounds.Width, avatar.Top + offset));
                g.DrawImageUnscaled(page, 0, offset);
                g.ResetClip();
                if (side > 0)
                {
                    var destination = new Rectangle(avatar.Left + (avatar.Width - side) / 2, avatar.Top, side, side);
                    g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    g.DrawImage(page, destination, avatar, GraphicsUnit.Pixel);
                }
                bottomStart = avatar.Bottom + extra;
            }
            else if (!avatar.IsEmpty && extra > 0)
            {
                // Center the compact phone row in the shrinking header.
                g.DrawImageUnscaledAndClipped(page, new Rectangle(0, 0, bounds.Width, avatar.Top));
                g.SetClip(new Rectangle(0, avatar.Top + extra / 2, bounds.Width, gap - avatar.Top));
                g.DrawImageUnscaled(page, 0, extra / 2);
                g.ResetClip();
            }
            else if (extra < 0)
            {
                int split = bottomStart = bounds.Height - footer;
                g.DrawImageUnscaledAndClipped(page, new Rectangle(0, 0, bounds.Width, split));
                int depth = Math.Min(-extra, LogicalToDeviceUnits(12));
                var edge = new Rectangle(0, split - depth, bounds.Width, depth);
                using var brush = new LinearGradientBrush(edge, Color.FromArgb(0, BackColor), BackColor, LinearGradientMode.Vertical);
                g.FillRectangle(brush, edge);
            }
            else g.DrawImageUnscaledAndClipped(page, new Rectangle(0, 0, bounds.Width, gap));
            g.SetClip(new Rectangle(0, bottomStart, bounds.Width, bounds.Height - bottomStart));
            g.DrawImageUnscaled(page, 0, extra);
            g.ResetClip();

            // Per-pixel layered windows don't receive the normal DWM corners.
            var box = new Rectangle(0, 0, frame.Width - 1, frame.Height - 1);
            int radius = LogicalToDeviceUnits(8);
            var size = new Size(radius, radius);
            using var cut = new GraphicsPath(FillMode.Alternate);
            cut.AddRectangle(Rectangle.Inflate(box, 2, 2));
            cut.AddRoundedRectangle(box, size);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.CompositingMode = CompositingMode.SourceCopy;
            g.FillPath(Brushes.Transparent, cut);
            using var pen = new Pen(border, LogicalToDeviceUnits(1));
            g.DrawRoundedRectangle(pen, box, size);
        }
        return LayeredBitmap.Present(host.Handle, frame, bounds.Location);
    }

    internal void Finish()
    {
        if (page == null) return;
        page.Dispose();
        page = null;
        Hide();
        SendToBack();
        if (Parent is not { IsHandleCreated: true } host) return;
        SetWindowLong(host.Handle, ExStyle, GetWindowLong(host.Handle, ExStyle) & ~Layered);
        if (host.Visible) host.Refresh();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) page?.Dispose();
        base.Dispose(disposing);
    }

    [DllImport("user32.dll")] private static extern int GetWindowLong(nint hwnd, int index);
    [DllImport("user32.dll")] private static extern int SetWindowLong(nint hwnd, int index, int value);
}
