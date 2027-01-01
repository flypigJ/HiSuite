using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Drawing.Text;

namespace CleanShare.Desktop;

internal enum SharePage { Nearby, History }

internal static class DesktopSymbol
{
    private static readonly Lazy<string> Family = new(() =>
    {
        using var list = new InstalledFontCollection();
        return list.Families.Any(f => f.Name == "Segoe Fluent Icons") ? "Segoe Fluent Icons" : "Segoe MDL2 Assets";
    });

    internal static void Draw(Graphics g, string glyph, Rectangle bounds, Color tint, float size)
    {
        using var font = new Font(Family.Value, size);
        TextRenderer.DrawText(g, glyph, font, bounds, tint, TextFormatFlags.VerticalCenter |
            TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);
    }
}

// The settings page can take longer to rebuild than the entire slide. Start on
// the first painted frame, then keep that clock across subsequent row rebuilds.
internal sealed class SwitchSlide(float from, bool on)
{
    private long? started;
    internal bool On { get; } = on;
    internal void Start() => started ??= Stopwatch.GetTimestamp();
    internal float Position
    {
        get
        {
            if (started is not { } stamp) return from;
            float progress = (float)Stopwatch.GetElapsedTime(stamp).TotalMilliseconds / RowTransition.DurationMs;
            return from + ((On ? 1f : 0f) - from) * UiMotion.EaseOutCubic(progress);
        }
    }
}

// CommShare uses a 32-dip icon gutter, a one-pixel divider and a blue check
// for the current route. Rows are native buttons for keyboard and screen readers.
internal enum RowEnd { None, More, Down, Check, Remove, Toggle, Plus }
internal sealed partial class ShareRow : Button
{
    private readonly PopupTheme theme;
    private readonly string glyph;
    private readonly Font hintFont = new(PopupTheme.Typeface, 8.25f);
    private readonly RowTransition selection;
    private SwitchSlide? slide;
    private readonly RowEnd end;
    private readonly bool selected;
    private readonly bool identity;
    private readonly bool online;
    private Bitmap? art;
    private readonly string trailing;
    private readonly Color? status;
    private bool hover, pressed;
    internal bool Separator;
    internal string Hint;
    internal bool OmitCheck;
    internal bool HasCheck => end == RowEnd.Check && selected;
    internal Point CheckCenter => new(Width - LogicalToDeviceUnits(13), Height / 2);

    internal ShareRow(PopupTheme colors, string icon, string text, string hint, Action? action,
        RowEnd right = RowEnd.None, bool active = false, bool header = false, bool connected = false,
        string suffix = "", Color? suffixColor = null)
    {
        theme = colors;
        glyph = icon;
        end = right;
        selected = active;
        identity = header;
        online = connected;
        trailing = suffix;
        status = suffixColor;
        Text = text;
        Hint = hint;
        AccessibleName = text;
        AccessibleDescription = string.Join("，", new[] { hint, suffix, selected ? "已选中" : "" }.Where(v => v.Length > 0));
        AccessibleRole = action == null ? AccessibleRole.StaticText :
            end == RowEnd.Toggle ? AccessibleRole.CheckButton : end == RowEnd.Check ? AccessibleRole.RadioButton : AccessibleRole.PushButton;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseMnemonic = false;
        AutoSize = false;
        DoubleBuffered = true;
        Margin = Padding.Empty;
        TabStop = action != null;
        if (action != null) { Cursor = Cursors.Hand; Click += (_, _) => action(); }
        Font = new Font(PopupTheme.Typeface, 9f, identity ? FontStyle.Bold : FontStyle.Regular);
        selection = new(this);
    }

    internal float SwitchPosition => slide?.Position ?? (selected ? 1f : 0f);

    internal void AnimateSwitch(SwitchSlide transition)
    {
        slide = transition;
        Invalidate();
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hover = TabStop; Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hover = false; Invalidate(); }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); pressed = TabStop && e.Button == MouseButtons.Left; Invalidate(); }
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
        var g = e.Graphics;
        int D(int v) => LogicalToDeviceUnits(v);
        var bg = identity ? theme.Canvas : theme.Card;
        g.Clear(bg);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if ((hover || pressed) && Enabled)
        {
            using var shade = new SolidBrush(Color.FromArgb(pressed ? 24 : 12, theme.Text));
            g.FillRoundedRectangle(shade, Rectangle.Inflate(ClientRectangle, 0, -D(2)), new Size(D(20), D(20)));
        }
        if (Focused && ShowFocusCues)
        {
            using var focus = new Pen(theme.Accent, D(1));
            g.DrawRoundedRectangle(focus, Rectangle.Inflate(ClientRectangle, -D(1), -D(1)), new Size(D(16), D(16)));
        }
        int middle = Height / 2;
        int left = D(identity ? 36 : 32);
        Color ink = !Enabled ? theme.Muted : selected && end == RowEnd.Check ? theme.Accent : theme.Text;
        Color symbol = identity ? theme.Muted : ink;
        if (glyph == ShareIcons.Devices)
        {
            DeviceArtwork.DrawDevice(g, new(D(2), middle - D(10), D(19), D(19)), symbol, false);
            using var inset = new SolidBrush(bg);
            g.FillRoundedRectangle(inset, new Rectangle(D(14), middle - D(6), D(11), D(17)), new Size(D(3), D(3)));
            DeviceArtwork.DrawDevice(g, new(D(12), middle - D(5), D(15), D(15)), symbol, true);
        }
        else if (glyph.EndsWith(".png", StringComparison.Ordinal))
        {
            int side = D(identity ? 32 : 20);
            var area = new Rectangle((D(identity ? 32 : 26) - side) / 2, middle - side / 2, side, side);
            if (glyph is "phone.png" or "computer.png") DeviceArtwork.DrawDevice(g, area, symbol, glyph == "phone.png");
            else if (glyph is ShareIcons.Incoming or ShareIcons.Outgoing)
            {
                art ??= ShareArtwork.LoadGlyph(glyph);
                float scale = .86f * Math.Min(area.Width / (float)art.Width, area.Height / (float)art.Height);
                int w = (int)Math.Round(art.Width * scale), h = (int)Math.Round(art.Height * scale);
                PopupControls.DrawTinted(g, art, new(area.X + (area.Width - w) / 2, area.Y + (area.Height - h) / 2, w, h), symbol);
            }
            else ShareIcons.Draw(g, art ??= ShareArtwork.LoadGlyph(glyph), area);
        }
        else
            DesktopSymbol.Draw(g, glyph, new(0, 0, D(identity ? 32 : 26), Height), symbol, identity ? 18f : 12f);
        if (identity && online)
        {
            using var cutout = new SolidBrush(bg);
            using var dot = new SolidBrush(theme.Success);
            g.FillEllipse(cutout, D(19), D(20), D(12), D(12));
            g.FillEllipse(dot, D(21), D(22), D(8), D(8));
        }

        const TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter |
            TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis;
        int right = Width - D(end switch { RowEnd.None => 8, RowEnd.Toggle => 40, _ => 28 });
        int hintWidth = Math.Max(1, right - left);
        if (trailing.Length > 0)
        {
            int w = Math.Min(D(85), TextRenderer.MeasureText(g, trailing, hintFont, new Size(D(180), D(32)), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix).Width + D(4));
            TextRenderer.DrawText(g, trailing, hintFont, new Rectangle(right - w, Hint.Length > 0 ? middle - D(17) : 0, w,
                Hint.Length > 0 ? D(18) : Height), status ?? theme.Muted, flags | TextFormatFlags.Right);
            right -= w + D(4);
        }
        int maxWidth = Math.Max(1, right - left);
        int x = identity ? left + D(3) : left;
        int y = Hint.Length > 0 ? middle - D(17) : 0;
        TextRenderer.DrawText(g, Text, Font, new Rectangle(x, y, maxWidth, Hint.Length > 0 ? D(18) : Height), ink, flags);
        if (Hint.Length > 0)
            TextRenderer.DrawText(g, Hint, hintFont, new Rectangle(x, middle + D(1), hintWidth, D(16)), theme.Muted, flags);
        if (Separator)
        {
            using var line = new Pen(theme.Border);
            g.DrawLine(line, left, Height - 1, Width - D(8), Height - 1);
        }
        if (end == RowEnd.Toggle)
        {
            slide?.Start();
            float position = SwitchPosition;
            // A newly composed row has no window handle until it is mounted.
            if (slide is { } motion && position != (motion.On ? 1f : 0f) && selection.Progress >= 1)
                selection.Start(motionEnabled: true);
            DrawSwitch(g, Width - D(7), middle, DeviceDpi, bg, theme, position, Enabled);
            return;
        }
        if (HasCheck && !OmitCheck)
            DrawCheck(g, CheckCenter, DeviceDpi, ink);
        else if (end is not (RowEnd.None or RowEnd.Check))
        {
            string marker = end switch { RowEnd.More => "\uE76C", RowEnd.Down => "\uE70D", RowEnd.Plus => "\uE710", _ => "\uE711" };
            DesktopSymbol.Draw(g, marker, new Rectangle(Width - D(26), 0, D(26), Height), theme.Muted, end == RowEnd.Plus ? 11 : 9);
        }
        DrawRefreshReveal(g);
    }

    internal static void DrawCheck(Graphics g, Point center, int dpi, Color ink)
    {
        using var pen = new Pen(ink, Math.Max(1, dpi / 96f * 1.24f))
            { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        float unit = dpi / 96f * .8f;
        g.DrawLines(pen, new PointF[] { new(center.X - 7*unit, center.Y),
            new(center.X - 2*unit, center.Y + 5*unit), new(center.X + 7*unit, center.Y - 5*unit) });
    }

    internal static void DrawSwitch(Graphics g, int right, int middle, int dpi, Color background, PopupTheme theme, bool on, bool enabled) =>
        DrawSwitch(g, right, middle, dpi, background, theme, on ? 1f : 0f, enabled);

    private static void DrawSwitch(Graphics g, int right, int middle, int dpi, Color background, PopupTheme theme, float position, bool enabled)
    {
        int D(int v) => (v * dpi + 48) / 96;
        int h = D(16), w = D(28), diameter = D(10);
        var track = new Rectangle(right - w, middle - h / 2, w, h);
        var off = UiMotion.Lerp(background, theme.Text, enabled ? .71f : .45f);
        if (position > 0)
        {
            using var fill = new SolidBrush(Color.FromArgb((int)MathF.Round(255 * position), enabled ? theme.Accent : off));
            g.FillRoundedRectangle(fill, track, new Size(h, h));
        }
        if (position < 1)
        {
            float stroke = dpi / 96f;
            using var edge = new Pen(Color.FromArgb((int)MathF.Round(255 * (1 - position)), off), stroke);
            var outline = RectangleF.Inflate(track, -stroke / 2, -stroke / 2);
            g.DrawRoundedRectangle(edge, outline, new SizeF(outline.Height, outline.Height));
        }
        int inset = (h - diameter) / 2;
        using var knob = new SolidBrush(UiMotion.Lerp(off, background, position));
        float x = track.X + inset + (w - 2 * inset - diameter) * position;
        g.FillEllipse(knob, x, middle - diameter / 2, diameter, diameter);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { art?.Dispose(); hintFont.Dispose(); selection.Dispose(); }
        base.Dispose(disposing);
    }
}

internal sealed partial class HeaderAction : Button
{
    private readonly PopupTheme theme;
    private readonly string glyph;
    private readonly bool badge;
    private bool hover;

    internal HeaderAction(PopupTheme colors, string icon, string label, Action action, bool highlight)
    {
        theme = colors;
        glyph = icon;
        Text = AccessibleName = label;
        badge = highlight;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        DoubleBuffered = true;
        Cursor = Cursors.Hand;
        Click += (_, _) => action();
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hover = true; Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hover = false; Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(theme.Canvas);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (hover || (Focused && ShowFocusCues))
        {
            using var b = new SolidBrush(theme.Secondary);
            g.FillEllipse(b, (Width - Height) / 2, 0, Height, Height);
        }
        if (DrawRefreshSpinner(g)) return;
        DesktopSymbol.Draw(g, glyph, ClientRectangle, hover ? theme.Accent : theme.Muted, 11.5f);
        if (badge)
        {
            using var dot = new SolidBrush(theme.Danger);
            g.FillEllipse(dot, Width - LogicalToDeviceUnits(9), LogicalToDeviceUnits(1), LogicalToDeviceUnits(5), LogicalToDeviceUnits(5));
        }
    }
}
