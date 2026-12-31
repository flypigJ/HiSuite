using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace CommShare.Desktop;

// The program icon and the Windows network glyph have separate lifetimes.
internal static class SignalArtwork
{
    // The popup, taskbar and Win+A all draw the same firmware glyphs. Decode
    // them only on first use, and serialize access to the shared GDI+ images.
    private static readonly Lock Gate = new();
    private static Bitmap? layers;
    private static Bitmap? labels;

    private static Stream Resource(string file) =>
        typeof(SignalArtwork).Assembly.GetManifestResourceStream("CommShare.Assets." + file)
        ?? throw new InvalidDataException(file);

    internal static Icon TrayIcon(Size size)
    {
        using var stream = Resource("communicationshare.ico");
        using var source = new Icon(stream, size);
        return (Icon)source.Clone();
    }

    internal static Bitmap LoadGlyph(string file)
    {
        using var stream = Resource(file);
        using var image = Image.FromStream(stream);
        return new Bitmap(image);
    }

    // This display choice does not change the phone's reported access technology.
    internal static string? RadioLabel(string? radio, bool mobile) => radio switch
    {
        null or "" => mobile ? "5A" : null,
        "5G" => "5A",
        _ => radio
    };

    // Keep the MateBook bars and traffic arrows registered to the same viewBox.
    internal static void Draw(Graphics g, Rectangle area, Color color, int? bars, string? radio, bool mobile, Traffic activity,
        bool taskbar = false)
    {
        lock (Gate) DrawSignal(g, area, color, bars, radio, mobile, activity, taskbar);
    }

    private static void DrawSignal(Graphics g, Rectangle area, Color color, int? bars, string? radio, bool mobile,
        Traffic activity, bool taskbar)
    {
        // The taskbar mask covers a 16-DIP square, but adjacent shell glyphs
        // have about 12 DIPs of ink. Center the original 176:100 artwork in it.
        int height = Math.Min(taskbar ? (int)Math.Round(area.Height * .75) : area.Height,
            (int)Math.Round(area.Width * 100 / 176d));
        if (height <= 0) return;
        int drawWidth = taskbar ? Math.Min(area.Width, (int)Math.Round(height * 176 / 100d)) : area.Width;
        var target = new Rectangle(area.X + (area.Width - drawWidth) / 2, area.Y + (area.Height - height) / 2, drawWidth, height);
        void Layer(int row) => PopupControls.DrawTinted(g, layers ??= LoadGlyph("signal-layers.png"),
            target, color, new Rectangle(10, row * 128 + 14, 176, 100));
        if (bars.HasValue) Layer(Math.Clamp(bars.Value, 0, 5));
        else if (mobile)
        {
            // No reading from either source. An empty five-bar glyph is reserved for zero.
            using var pen = new Pen(color, Math.Max(1f, target.Height * .10f))
                { StartCap = LineCap.Round, EndCap = LineCap.Round };
            float mid = target.Top + target.Height * .5f;
            g.DrawLine(pen, target.Left + target.Width * .57f, mid, target.Left + target.Width * .9f, mid);
        }
        int row = RadioLabel(radio, mobile) switch { "2G" => 0, "3G" => 1, "4G" => 2, "5A" => 3, _ => -1 };
        if (row >= 0)
        {
            // Fit the entire handset symbol above the arrows without stretching
            // the lettering to the different aspect ratio of the Windows slot.
            int width = (int)Math.Round(Math.Min(target.Width * .45, target.Height * .8));
            var box = new Rectangle(target.X, target.Y, width, (int)Math.Round(width * 80d / 128));
            PopupControls.DrawTinted(g, labels ??= LoadGlyph("cellular-labels.png"),
                box, color, new Rectangle(0, row * 80, 128, 80));
        }
        if (mobile) Layer(activity switch
        {
            Traffic.Upload => 11,
            Traffic.Download => 12,
            Traffic.Upload | Traffic.Download => 13,
            _ => 10
        });
    }

    internal static void Release()
    {
        lock (Gate)
        {
            labels?.Dispose();
            layers?.Dispose();
            labels = layers = null;
        }
    }
}

// Animate just the pixels in an existing row. Elapsed time keeps the endpoint
// independent of timer coalescing during Bluetooth and network callbacks.
internal sealed class RowTransition : IDisposable
{
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 15 };
    private readonly System.Diagnostics.Stopwatch clock = new();
    private readonly Control owner;
    internal float Progress => clock.IsRunning ? Math.Min(1, (float)clock.Elapsed.TotalMilliseconds / 160) : 1;

    internal RowTransition(Control control)
    {
        owner = control;
        timer.Tick += (_, _) =>
        {
            if (!owner.Visible || Progress >= 1) Finish();
            owner.Invalidate();
        };
    }

    internal void Start()
    {
        if (!owner.Visible || !owner.IsHandleCreated || !UiMotion.Enabled) { Finish(); return; }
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

internal sealed class ConnectionStatus : CenteredLabel
{
    private readonly RowTransition transition;
    internal readonly ActionChip Renew = new("重新配对");

    internal ConnectionStatus() : base("", 8.25f)
    {
        transition = new(this);
        DoubleBuffered = true;
        Controls.Add(Renew);
        TextChanged += (_, _) =>
        {
            // Rapid engine progress messages share one entrance. Never fade
            // the line to an empty frame or show stale text after a route change.
            if (transition.Progress >= 1) transition.Start();
        };
        VisibleChanged += (_, _) => { if (!Visible) transition.Finish(); };
    }

    internal void FinishTransition() => transition.Finish();

    // Keep a single full-width status row. Shrinking the label to the new
    // text width first lets Windows display a cropped copy of the old text.
    internal void ArrangeLink()
    {
        if (!Renew.Visible) return;
        int available = Math.Max(1, Width - Renew.Width);
        Renew.Location = new Point((available + Math.Min(available, PreferredWidth)) / 2, (Height - Renew.Height) / 2);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        float progress = UiMotion.EaseOutCubic(transition.Progress);
        var ink = UiMotion.Lerp(BackColor, ForeColor, .65f + .35f * progress);
        var box = ClientRectangle;
        if (Renew.Visible) box.Width = Math.Max(1, box.Width - Renew.Width);
        DrawCaption(e.Graphics, box, ink);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) transition.Dispose();
        base.Dispose(disposing);
    }
}

internal sealed class SurfaceCard : TableLayoutPanel
{
    private PopupTheme theme = PopupTheme.Dark;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal PopupTheme Theme
    {
        get => theme;
        set { theme = value; BackColor = value.Canvas; Invalidate(true); }
    }

    internal SurfaceCard()
    {
        DoubleBuffered = true;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        ColumnCount = 1;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Margin = Padding.Empty;
        GrowStyle = TableLayoutPanelGrowStyle.AddRows;
    }

    // Every row paints its slice of a single outline, including on hover.
    internal void PaintRow(Graphics g, int top, Color fill)
    {
        g.Clear(theme.Canvas);
        if (Width <= 2 || Height <= 2) return;
        int d = Math.Min(LogicalToDeviceUnits(22), Math.Min(Width, Height) - 1);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var brush = new SolidBrush(fill);
        g.FillRoundedRectangle(brush, new Rectangle(0, -top, Width - 1, Height - 1), new Size(d, d));
    }
}

// The radio generation is learned separately. Wi-Fi Direct strength alone never implies 4G/5G.
internal sealed class RadioBadge : Control
{
    private int? bars;
    private bool mobile;
    private Traffic activity;

    internal RadioBadge()
    {
        DoubleBuffered = true;
        TabStop = Visible = false;
        Margin = new Padding(0, 0, LogicalToDeviceUnits(4), 0);
        Size = LogicalToDeviceUnits(new Size(30, 20));
        Anchor = AnchorStyles.Right;
    }

    internal void UpdateSignal(SignalReading reading, bool onPhone, Traffic traffic)
    {
        string radio = reading.Radio ?? "";
        if (Text != radio || bars != reading.Bars || activity != traffic || mobile != onPhone)
        {
            Text = radio;
            bars = reading.Bars;
            mobile = onPhone;
            activity = traffic;
            string? label = SignalArtwork.RadioLabel(radio, mobile);
            if (mobile && radio.Length == 0) label += "（默认）";
            AccessibleName = $"共享链路信号 {label} " + (bars.HasValue ? $"{bars} 格" : "强度未知") +
                (traffic.HasFlag(Traffic.Upload) ? " 上行" : "") + (traffic.HasFlag(Traffic.Download) ? " 下行" : "");
            Invalidate();
        }
        Visible = bars.HasValue || radio.Length != 0 || mobile;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(BackColor);
        SignalArtwork.Draw(e.Graphics, ClientRectangle, ForeColor, bars, Text, mobile, activity);
    }
}

internal sealed class PhoneAvatar : Control
{
    // Shared with the device picker so a change of state never moves the handset.
    internal const int TopInset = 2, Side = 32, NameHeight = 18, CaptionHeight = 22;
    private readonly Bitmap glyph = SignalArtwork.LoadGlyph("phone.png");
    private readonly System.Windows.Forms.Timer pulseTimer = new() { Interval = 15 };
    private PopupTheme theme = PopupTheme.Dark;
    private bool connected;
    private bool connecting;
    private readonly System.Diagnostics.Stopwatch pulse = new();

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal PopupTheme Theme
    {
        get => theme;
        set { if (theme != value) { theme = value; Invalidate(); } }
    }

    internal PhoneAvatar()
    {
        DoubleBuffered = true;
        TabStop = false;
        Margin = Padding.Empty;
        Size = LogicalToDeviceUnits(new Size(Side, Side));
        pulseTimer.Tick += (_, _) =>
        {
            if (!Visible || !connecting) { pulseTimer.Stop(); return; }
            Invalidate();
        };
    }

    internal void SetConnectionState(bool isConnected, bool isConnecting)
    {
        if (connected == isConnected && connecting == isConnecting) return;
        connected = isConnected;
        connecting = isConnecting;
        SyncPulse();
        Invalidate();
    }

    private void SyncPulse()
    {
        bool shouldRun = connecting && Visible && UiMotion.Enabled;
        if (pulseTimer.Enabled == shouldRun) return;
        if (shouldRun) pulse.Restart();
        else pulse.Reset();
        pulseTimer.Enabled = shouldRun;
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        base.OnVisibleChanged(e);
        SyncPulse();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        var backdrop = theme.Canvas;
        g.Clear(backdrop);
        g.SmoothingMode = SmoothingMode.AntiAlias;

        float D(float v) => LogicalToDeviceUnits((int)MathF.Round(v * 10f)) / 10f;

        DrawGlyph(g, glyph, ClientRectangle, theme.Muted);
        if (connected || connecting)
        {
            float wave = pulse.IsRunning ? (float)(0.5 - 0.5 * Math.Cos(pulse.Elapsed.TotalSeconds * Math.Tau / 1.25)) : 1;
            float dot = D(5 + 2 * wave);
            float dx = Width - D(7) - dot / 2;
            float dy = Height - D(6) - dot / 2;
            float cutout = D(2.0f);
            using (var cut = new SolidBrush(backdrop))
                g.FillEllipse(cut, dx - cutout, dy - cutout, dot + cutout * 2f, dot + cutout * 2f);
            using var fill = new SolidBrush(connected ? theme.Success : UiMotion.Lerp(theme.Canvas, theme.Muted, .4f + .6f * wave));
            g.FillEllipse(fill, dx, dy, dot, dot);
        }
    }

    internal static void DrawGlyph(Graphics g, Bitmap glyph, Rectangle box, Color tint)
    {
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        float scale = Math.Min((float)box.Width / glyph.Width, (float)box.Height / glyph.Height) * 0.86f;
        int width = (int)MathF.Round(glyph.Width * scale);
        int height = (int)MathF.Round(glyph.Height * scale);
        var target = new Rectangle(box.X + (box.Width - width) / 2, box.Y + (box.Height - height) / 2, width, height);
        PopupControls.DrawTinted(g, glyph, target, tint);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { pulseTimer.Dispose(); glyph.Dispose(); }
        base.Dispose(disposing);
    }
}

// The check mark follows the confirmed preference, not the current Internet route.
internal sealed class RouteOption : RadioButton
{
    private readonly Font hintFont = new(PopupTheme.Typeface, 8.25f);
    private readonly RowTransition selection;
    private bool hovering, pressed;
    internal string Route { get; }

    internal RouteOption(string route, string label, Action<string> choose)
    {
        Route = route;
        Text = label;
        AccessibleName = label;
        if (route == "auto") AccessibleDescription = "优先使用 Wi-Fi";
        AutoCheck = false;
        AutoSize = false;
        DoubleBuffered = true;
        Cursor = Cursors.Hand;
        // 9 pt = 12 effective pixels, matching the Win+A tile captions.
        Height = LogicalToDeviceUnits(route == "auto" ? 48 : 36);
        Font = new Font(PopupTheme.Typeface, 9f);
        selection = new(this);
        CheckedChanged += (_, _) => { if (Checked) selection.Start(); else selection.Finish(); };
        VisibleChanged += (_, _) => { if (!Visible) selection.Finish(); };
        Click += (_, _) => choose(Route);
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hovering = true; Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hovering = false; Invalidate(); }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); pressed = e.Button == MouseButtons.Left; Invalidate(); }
    protected override void OnMouseCaptureChanged(EventArgs e) { base.OnMouseCaptureChanged(e); pressed = false; Invalidate(); }

    protected override bool ProcessDialogKey(Keys keyData)
    {
        if (keyData == Keys.Enter) { PerformClick(); return true; }
        if (keyData is Keys.Down or Keys.Right or Keys.Up or Keys.Left && Parent is not null)
            return Parent.SelectNextControl(this, keyData is Keys.Down or Keys.Right, true, false, true);
        return base.ProcessDialogKey(keyData);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var card = (SurfaceCard)Parent!;
        var theme = card.Theme;
        var g = e.Graphics;
        var fill = Enabled && (hovering || pressed)
            ? UiMotion.Lerp(theme.Card, theme.Text, (pressed ? 24 : 12) / 255f) : theme.Card;
        card.PaintRow(g, Top, fill);
        int D(int v) => LogicalToDeviceUnits(v);
        if (Focused && ShowFocusCues)
        {
            using var focus = new Pen(theme.Accent, D(1));
            g.DrawRoundedRectangle(focus, Rectangle.Inflate(ClientRectangle, -D(2), -D(2)), new Size(D(16), D(16)));
        }
        int left = D(38);
        float reveal = UiMotion.EaseOutCubic(selection.Progress);
        Color color = !Enabled ? theme.Muted : Checked ? UiMotion.Lerp(theme.Text, theme.Accent, reveal) : theme.Text;
        const TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix;
        int middle = Height / 2;
        var caption = new Rectangle(left, 0, Width - left - D(40), Height);
        if (Route == "auto")
        {
            caption.Height = D(18);
            caption.Y = middle - D(17);
            var sub = new Rectangle(left, middle + D(1), caption.Width, D(16));
            TextRenderer.DrawText(g, AccessibleDescription, hintFont, sub, theme.Muted, flags);
        }
        TextRenderer.DrawText(g, Text, Font, caption, color, flags);
        if (Route != "phone")
        {
            using var line = new Pen(theme.Border);
            g.DrawLine(line, left, Height - 1, Width - D(14), Height - 1);
        }
        g.TranslateTransform(D(19), middle);
        g.ScaleTransform(DeviceDpi / 96f * .8f, DeviceDpi / 96f * .8f);
        DrawGlyph(g, Route, color);
        if (!Checked) return;
        g.ResetTransform();
        g.TranslateTransform(Width - D(19), middle);
        g.ScaleTransform(DeviceDpi / 96f * .8f, DeviceDpi / 96f * .8f);
        DrawGlyph(g, "check", color, reveal);
    }

    internal static void DrawGlyph(Graphics g, string glyph, Color color, float reveal = 1)
    {
        using var pen = new Pen(color, 1.55f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        if (glyph == "wifi")
        {
            foreach (int r in new[] { 6, 10, 14 }) g.DrawArc(pen, -r, 7-r, r*2, r*2, 225, 90);
            using var dot = new SolidBrush(color);
            g.FillEllipse(dot, -1.6f, 5, 3.2f, 3.2f);
        }
        else if (glyph == "auto")
        {
            g.DrawArc(pen, -10, -5, 10, 10, 145, 125);
            g.DrawArc(pen, 0, -5, 10, 10, -35, 125);
            g.DrawLines(pen, new Point[] { new(-5,-5), new(7,-5), new(4,-8) });
            g.DrawLines(pen, new Point[] { new(5,5), new(-7,5), new(-4,8) });
        }
        else if (glyph == "phone")
        {
            g.DrawLines(pen, new Point[] { new(-3,-8), new(-3,8), new(-7,4) });
            g.DrawLines(pen, new Point[] { new(3,8), new(3,-8), new(7,-4) });
        }
        else if (reveal <= .34f)
            g.DrawLine(pen, -7, 0, -7 + 5 * reveal / .34f, 5 * reveal / .34f);
        else
        {
            float edge = (reveal - .34f) / .66f;
            g.DrawLines(pen, new PointF[] { new(-7,0), new(-2,5), new(-2 + 9 * edge, 5 - 10 * edge) });
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { hintFont.Dispose(); selection.Dispose(); }
        base.Dispose(disposing);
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
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        var crop = source ?? new Rectangle(Point.Empty, glyph.Size);
        g.DrawImage(glyph, target, crop.X, crop.Y, crop.Width, crop.Height, GraphicsUnit.Pixel, attributes);
    }

    internal static void DrawRefresh(Graphics g, Pen pen)
    {
        g.DrawArc(pen, -8, -8, 16, 16, 22, 313);
        g.DrawLines(pen, new Point[] { new(3, -3), new(8, -3), new(8, -8) });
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
