using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace CleanShare.Desktop;

// Shared visual primitives adapted from CommShare. No dependency on its network stack.
internal static class ShareArtwork
{
    internal static Bitmap LoadGlyph(string file)
    {
        // The embedded ICO contains the original 256 px launcher artwork.
        if (file == ShareIcons.Nearby)
        {
            using var launcher = ShareIcons.Launcher(256);
            return launcher.ToBitmap();
        }
        using var stream = typeof(ShareArtwork).Assembly.GetManifestResourceStream("CleanShare.Desktop.Assets." + file)
            ?? throw new InvalidOperationException("缺少桌面图标");
        using var image = Image.FromStream(stream);
        // The firmware PNGs can be indexed. TextureBrush needs an independent RGB bitmap.
        return new Bitmap(image);
    }
}

// Animate just the pixels in an existing row. Elapsed time keeps the endpoint
// independent of timer coalescing during Bluetooth and network callbacks.
internal sealed class RowTransition : IDisposable
{
    internal const int DurationMs = 160;
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 15 };
    private readonly System.Diagnostics.Stopwatch clock = new();
    private readonly Control owner;
    internal float Progress => clock.IsRunning ? Math.Min(1, (float)clock.Elapsed.TotalMilliseconds / DurationMs) : 1;

    internal RowTransition(Control control)
    {
        owner = control;
        timer.Tick += (_, _) =>
        {
            if (!owner.Visible || Progress >= 1) Finish();
            owner.Invalidate();
        };
    }

    internal void Start(bool? motionEnabled = null)
    {
        if (!owner.Visible || !owner.IsHandleCreated || !(motionEnabled ?? UiMotion.Enabled)) { Finish(); return; }
        clock.Restart();
        timer.Start();
    }

    internal void Finish() { timer.Stop(); clock.Reset(); }
    public void Dispose() => timer.Dispose();
}

// GDI's default overhang padding is asymmetric. Keep it for measurement, but
// center the visible glyphs in the same way as the owner-drawn device rows.
internal class CenteredLabel : Label
{
    internal CenteredLabel(string text, float size, bool bold = false)
    {
        AutoSize = true;
        UseMnemonic = false;
        Margin = Padding.Empty;
        Font = new Font(PopupTheme.Typeface, size, bold ? FontStyle.Bold : FontStyle.Regular);
        Text = text;
        TextAlign = ContentAlignment.MiddleCenter;
    }

    protected override void OnPaint(PaintEventArgs e) => DrawCaption(e.Graphics, ClientRectangle, ForeColor);

    protected void DrawCaption(Graphics graphics, Rectangle box, Color ink)
    {
        var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix;
        flags |= TextAlign == ContentAlignment.MiddleLeft
            ? TextFormatFlags.Left | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis
            : TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding | TextFormatFlags.WordBreak;
        TextRenderer.DrawText(graphics, Text, Font, box, ink, flags);
    }
}

internal static class PopupControls
{
    internal static void DrawTinted(Graphics g, Bitmap glyph, Rectangle target, Color tint, Rectangle? source = null)
    {
        using var attributes = new ImageAttributes();
        attributes.SetColorMatrix(new ColorMatrix
        {
            Matrix00 = 0, Matrix11 = 0, Matrix22 = 0,
            Matrix40 = tint.R / 255f, Matrix41 = tint.G / 255f, Matrix42 = tint.B / 255f
        });
        var state = g.Save();
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.PixelOffsetMode = PixelOffsetMode.Half;
        attributes.SetWrapMode(WrapMode.TileFlipXY);
        var crop = source ?? new Rectangle(Point.Empty, glyph.Size);
        g.DrawImage(glyph, target, crop.X, crop.Y, crop.Width, crop.Height, GraphicsUnit.Pixel, attributes);
        g.Restore(state);
    }

    internal static void ApplyWindowFrame(Control window, PopupTheme theme)
    {
        if (!window.IsHandleCreated) return;
        int corner = 2; // DWMWCP_ROUND
        if (DwmSetWindowAttribute(window.Handle, 33, ref corner, sizeof(int)) == 0)
        {
            if (window.Region is not null)
            {
                var prev = window.Region;
                window.Region = null;
                prev.Dispose();
            }
            int dark = theme.IsDark ? 1 : 0;
            _ = DwmSetWindowAttribute(window.Handle, 20, ref dark, sizeof(int));
            uint border = (uint)(theme.WindowBorder.R | (theme.WindowBorder.G << 8) | (theme.WindowBorder.B << 16));
            _ = DwmSetWindowAttribute(window.Handle, 34, ref border, sizeof(uint));
            return;
        }
        Round(window, 14);
    }

    internal static void Round(Control control, int radius)
    {
        void Update()
        {
            int diameter = Math.Min(control.LogicalToDeviceUnits(radius * 2), Math.Min(control.Width, control.Height));
            if (diameter < 2) return;
            using var path = new GraphicsPath();
            path.AddRoundedRectangle(new Rectangle(0, 0, control.Width, control.Height), new Size(diameter, diameter));
            var previous = control.Region;
            control.Region = new Region(path);
            previous?.Dispose();
        }
        control.SizeChanged += (_, _) => Update();
        control.DpiChangedAfterParent += (_, _) => Update();
        Update();
    }

    internal static void RoundSurface(Control control, int radius, Func<Color>? borderColor = null)
    {
        control.Paint += (_, e) =>
        {
            if (control.Parent is null || control.Width <= 1 || control.Height <= 1) return;
            int diameter = Math.Min(control.LogicalToDeviceUnits(radius * 2), Math.Min(control.Width, control.Height) - 1);
            var rect = new Rectangle(0, 0, control.Width - 1, control.Height - 1);
            using var corners = new GraphicsPath(FillMode.Alternate);
            corners.AddRectangle(Rectangle.Inflate(control.ClientRectangle, 1, 1));
            corners.AddRoundedRectangle(rect, new Size(diameter, diameter));
            using var surface = new SolidBrush(control.Parent.BackColor);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.FillPath(surface, corners);
            if (borderColor is not null)
            {
                using var pen = new Pen(borderColor(), 1f);
                e.Graphics.DrawRoundedRectangle(pen, rect, new Size(diameter, diameter));
            }
        };
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attribute, ref int value, int size);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attribute, ref uint value, int size);
}

internal static class ShareIcons
{
    internal const string Devices = "MyDevices";
    internal const string Nearby = "Share.ic_shareSmallIcon.png";
    internal const string Folder = "Share.ic_folder_filled.png";
    internal const string Text = "Share.ic_file_txt.png";
    internal const string Incoming = "Share.notification_download.png";
    internal const string Outgoing = "Share.notification_upload.png";

    internal static string Document(string filename, bool folder = false)
    {
        if (folder) return Folder;
        var type = Path.GetExtension(filename).ToLowerInvariant() switch
        {
            ".pdf" => "pdf", ".doc" or ".docx" => "word", ".xls" or ".xlsx" => "excel",
            ".ppt" or ".pptx" => "powerpoint", ".txt" or ".md" => "txt",
            ".zip" => "zip", ".7z" or ".rar" or ".tar" or ".gz" => "compress",
            ".jpg" or ".jpeg" or ".png" or ".webp" or ".gif" or ".bmp" or ".heic" => "image",
            ".mp4" or ".mov" or ".avi" or ".mkv" or ".wmv" => "video",
            ".mp3" or ".wav" or ".flac" or ".ogg" => "audio",
            ".exe" => "exe", _ => "unknown"
        };
        return "Share.ic_file_" + type + ".png";
    }

    internal static Icon Launcher(int size)
    {
        using var stream = typeof(ShareIcons).Assembly.GetManifestResourceStream("CleanShare.Desktop.Assets.Share.ico")
            ?? throw new InvalidOperationException("缺少华为分享图标");
        using var icon = new Icon(stream, size, size);
        return (Icon)icon.Clone();
    }

    internal static void Draw(Graphics g, Bitmap art, Rectangle area, bool square = false)
    {
        var state = g.Save();
        float scale = Math.Min(area.Width / (float)art.Width, area.Height / (float)art.Height);
        int w = (int)Math.Round(art.Width * scale), h = (int)Math.Round(art.Height * scale);
        var rect = new Rectangle(area.X + (area.Width - w) / 2, area.Y + (area.Height - h) / 2, w, h);
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.PixelOffsetMode = PixelOffsetMode.Half;
        if (square)
        {
            // A GDI+ clip region has binary edges. Fill the curved outline with
            // the original artwork so corner coverage is antialiased as well.
            using var texture = new TextureBrush(art, WrapMode.TileFlipXY);
            texture.TranslateTransform(rect.X, rect.Y);
            texture.ScaleTransform(w / (float)art.Width, h / (float)art.Height);
            g.FillRoundedRectangle(texture, rect, new Size(w / 2, h / 2));
        }
        else
        {
            using var attributes = new ImageAttributes();
            attributes.SetWrapMode(WrapMode.TileFlipXY);
            g.DrawImage(art, rect, 0, 0, art.Width, art.Height, GraphicsUnit.Pixel, attributes);
        }
        g.Restore(state);
    }
}
