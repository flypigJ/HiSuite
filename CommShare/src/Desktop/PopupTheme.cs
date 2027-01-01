using System.ComponentModel;
using System.Drawing.Drawing2D;
using Microsoft.Win32;

namespace CommShare.Desktop;

internal enum ActionGlyph { Pair, Confirm, Share, Remove, Stop, Cancel, Switch, Refresh }

internal static class UiMotion
{
    private const uint GetClientAreaAnimation = 0x1042;
    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "SystemParametersInfoW")]
    private static extern bool SystemParametersInfo(uint action, uint parameter, out int value, uint flags);

    internal static bool Enabled => SystemInformation.UIEffectsEnabled &&
        SystemParametersInfo(GetClientAreaAnimation, 0, out int animate, 0) && animate != 0;

    internal static float EaseOutCubic(float t)
    {
        float clamped = Math.Clamp(t, 0f, 1f);
        float inv = 1f - clamped;
        return 1f - inv * inv * inv;
    }

    internal static bool StepTowards(ref float current, float target, float step)
    {
        if (!Enabled || MathF.Abs(target - current) <= step)
        {
            bool changed = current != target;
            current = target;
            return changed;
        }
        current += current < target ? step : -step;
        return true;
    }

    internal static Color Lerp(Color a, Color b, float t)
    {
        float k = Math.Clamp(t, 0f, 1f);
        return Color.FromArgb(
            (int)MathF.Round(a.A + (b.A - a.A) * k),
            (int)MathF.Round(a.R + (b.R - a.R) * k),
            (int)MathF.Round(a.G + (b.G - a.G) * k),
            (int)MathF.Round(a.B + (b.B - a.B) * k));
    }

    internal static Color BlendOver(Color backdrop, Color overlay)
    {
        if (overlay.A >= 255) return overlay;
        if (overlay.A <= 0) return backdrop;
        float a = overlay.A / 255f;
        float inv = 1f - a;
        return Color.FromArgb(255,
            (int)MathF.Round(overlay.R * a + backdrop.R * inv),
            (int)MathF.Round(overlay.G * a + backdrop.G * inv),
            (int)MathF.Round(overlay.B * a + backdrop.B * inv));
    }
}

internal sealed record PopupTheme(
    Color Canvas, Color Card, Color Text, Color Muted, Color Tint, Color Accent,
    Color Primary, Color OnPrimary, Color Secondary, Color Success, Color Warning, Color Danger,
    bool IsDark, Color Border,
    Color DangerTint, Color DangerText, Color WindowBorder)
{
    internal static readonly string Typeface = ResolveTypeface();

    private static string ResolveTypeface()
    {
        using var font = new Font("HarmonyOS Sans SC", 10f);
        return font.Name == "HarmonyOS Sans SC" ? font.Name : "Microsoft YaHei UI";
    }

    private static Color Rgb(int rgb) => Color.FromArgb(255, Color.FromArgb(rgb));

    internal static readonly PopupTheme Light = new(
        Canvas: Rgb(0xF1F3F5), Card: Color.White, Text: Rgb(0x191919), Muted: Rgb(0x606269),
        Tint: Rgb(0xDAE6FF), Accent: Rgb(0x0A59F7), Primary: Rgb(0x0A59F7), OnPrimary: Color.White,
        Secondary: Rgb(0xE4E7EB), Success: Rgb(0x20A85A), Warning: Rgb(0x995100), Danger: Rgb(0xC42B1C),
        IsDark: false, Border: Color.FromArgb(25, 0, 0, 0),
        DangerTint: Color.FromArgb(26, 196, 43, 28), DangerText: Rgb(0xC42B1C), WindowBorder: Rgb(0xDCDFE4));

    internal static readonly PopupTheme Dark = new(
        Canvas: Rgb(0x1C1F24), Card: Rgb(0x31353B), Text: Rgb(0xF3F4F6), Muted: Rgb(0xB3B8C2),
        Tint: Rgb(0x21385C), Accent: Rgb(0x8EB9FF), Primary: Rgb(0x2461DE), OnPrimary: Color.White,
        Secondary: Rgb(0x32363E), Success: Rgb(0x5CDA91), Warning: Rgb(0xFFBE48), Danger: Rgb(0xFF8283),
        IsDark: true, Border: Color.FromArgb(32, 255, 255, 255),
        DangerTint: Color.FromArgb(42, 255, 107, 107), DangerText: Rgb(0xFF8B8B), WindowBorder: Rgb(0x363940));

    internal static PopupTheme Current => Registry.GetValue(
        @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme", 1) is 0 ? Dark : Light;
}

internal sealed class ActionButton : Button
{
    private readonly System.Windows.Forms.Timer anim = new() { Interval = 16 };
    private bool hovering, pressed;
    private float hoverAnim, pressAnim;
    internal const int RowHeight = 36;
    internal const int StopHeight = 32;
    private ActionGlyph glyph;
    private PopupTheme theme = PopupTheme.Dark;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal ActionGlyph Glyph
    {
        get => glyph;
        set { if (glyph != value) { glyph = value; Invalidate(); } }
    }

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal PopupTheme Theme
    {
        get => theme;
        set { if (theme != value) { theme = value; Invalidate(); } }
    }

    internal ActionButton(string label, ActionGlyph initialGlyph)
    {
        glyph = initialGlyph;
        Text = label;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Cursor = Cursors.Hand;
        Dock = DockStyle.Fill;
        Font = new Font(PopupTheme.Typeface, 9f);
        MinimumSize = LogicalToDeviceUnits(new Size(68, StopHeight));
        Margin = Padding.Empty;
        DoubleBuffered = true;
        anim.Tick += (_, _) => StepAnimation();
    }

    private void KickAnimation()
    {
        if (!UiMotion.Enabled)
        {
            hoverAnim = hovering ? 1f : 0f;
            pressAnim = pressed ? 1f : 0f;
            anim.Stop();
            Invalidate();
            return;
        }
        if (!anim.Enabled) anim.Start();
    }

    private void StepAnimation()
    {
        bool moving = UiMotion.StepTowards(ref hoverAnim, hovering ? 1f : 0f, 0.16f);
        moving |= UiMotion.StepTowards(ref pressAnim, pressed ? 1f : 0f, 0.28f);
        Invalidate();
        if (!moving) anim.Stop();
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        base.OnVisibleChanged(e);
        if (!Visible)
        {
            anim.Stop();
            hovering = pressed = false;
            hoverAnim = pressAnim = 0f;
        }
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hovering = true; KickAnimation(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hovering = false; pressed = false; KickAnimation(); }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); pressed = e.Button == MouseButtons.Left; KickAnimation(); }
    protected override void OnMouseCaptureChanged(EventArgs e) { base.OnMouseCaptureChanged(e); pressed = false; KickAnimation(); }
    protected override void OnMouseUp(MouseEventArgs e) { base.OnMouseUp(e); pressed = false; KickAnimation(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        int D(int value) => LogicalToDeviceUnits(value);
        Color canvas = theme.Canvas;
        g.Clear(canvas);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        bool primary = glyph is ActionGlyph.Pair or ActionGlyph.Confirm or ActionGlyph.Share;
        bool danger = glyph == ActionGlyph.Remove;
        float hover = UiMotion.EaseOutCubic(hoverAnim);
        float press = UiMotion.EaseOutCubic(pressAnim);
        bool focus = Focused && ShowFocusCues;

        if (glyph == ActionGlyph.Stop)
        {
            var stopFill = Enabled ? UiMotion.Lerp(theme.Secondary, UiMotion.BlendOver(theme.Card, theme.DangerTint), hover)
                : UiMotion.Lerp(theme.Secondary, canvas, .52f);
            var stopInk = Enabled ? UiMotion.Lerp(theme.Text, theme.DangerText, hover) : theme.Muted;
            int inset = (int)Math.Round(D(1) * press);
            var rect = new Rectangle(inset, inset, Width - 1 - 2 * inset, Height - 1 - 2 * inset);
            var radius = new Size(rect.Height, rect.Height);
            using var brush = new SolidBrush(UiMotion.Lerp(stopFill, Color.Black, press * .1f));
            g.FillRoundedRectangle(brush, rect, radius);
            if (focus)
            {
                using var outline = new Pen(theme.Accent, D(1));
                g.DrawRoundedRectangle(outline, rect, radius);
            }
            TextRenderer.DrawText(g, Text, Font, ClientRectangle, stopInk, TextFormatFlags.HorizontalCenter |
                TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
            return;
        }

        // As in PC Manager, only the symbol is on a colored disc. The entire
        // column (including its caption) remains a native button target.
        Color fill = primary ? PopupTheme.Light.Primary : danger ? PopupTheme.Light.Danger : theme.Secondary;
        Color ink = primary || danger ? Color.White : theme.Text;
        if (!Enabled)
        {
            fill = UiMotion.Lerp(canvas, theme.Secondary, .7f);
            ink = theme.Muted;
        }
        else
        {
            fill = UiMotion.Lerp(fill, theme.Text, hover * .09f);
            fill = UiMotion.Lerp(fill, Color.Black, press * .10f);
        }
        // Center the complete icon + caption unit in each equal-width column.
        // Keep its footprint fixed while the disc animates under the pointer.
        int disc = D(30), gap = D(8), caption = D(48);
        int start = (Width - disc - gap - caption) / 2;
        float cx = start + disc / 2f, cy = Height / 2f;
        float diameter = disc - D(2) * press;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        using (var brush = new SolidBrush(fill))
            g.FillEllipse(brush, cx - diameter / 2, cy - diameter / 2, diameter, diameter);
        var frame = g.Save();
        g.TranslateTransform(cx, cy);
        float scale = diameter / 42f;
        g.ScaleTransform(scale, scale);
        DrawSymbol(g, ink);
        g.Restore(frame);

        var label = new Rectangle(start + disc + gap, 0, caption, Height);
        Color text = !Enabled ? theme.Muted : focus ? theme.Accent : danger ? theme.DangerText : theme.Text;
        TextRenderer.DrawText(g, Text, Font, label, text, TextFormatFlags.HorizontalCenter |
            TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
    }

    private void DrawSymbol(Graphics g, Color ink)
    {
        using var pen = new Pen(ink, 1.9f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        using var brush = new SolidBrush(ink);
        switch (glyph)
        {
            case ActionGlyph.Pair:
                g.RotateTransform(-45);
                g.DrawLine(pen, -3.5f, 0, 3.5f, 0);
                for (int i = 0; i < 2; i++)
                {
                    g.DrawArc(pen, 2, -4, 8, 8, -90, 180);
                    g.DrawLine(pen, 2.5f, -4, 6, -4);
                    g.DrawLine(pen, 2.5f, 4, 6, 4);
                    g.RotateTransform(180);
                }
                break;
            case ActionGlyph.Refresh:
                PopupControls.DrawRefresh(g, pen);
                break;
            case ActionGlyph.Switch:
                g.DrawLines(pen, new Point[] { new(-8, -4), new(8, -4), new(4, -8) });
                g.DrawLines(pen, new Point[] { new(8, 4), new(-8, 4), new(-4, 8) });
                break;
            case ActionGlyph.Share:
                g.FillEllipse(brush, -2, -3, 4, 4);
                g.DrawLine(pen, 0, -1, 0, 9);
                g.DrawArc(pen, -5, -6, 10, 10, 130, 280);
                g.DrawArc(pen, -9, -10, 18, 18, 130, 280);
                break;
            case ActionGlyph.Confirm:
                g.DrawLines(pen, new Point[] { new(-8, 0), new(-3, 5), new(8, -6) });
                break;
            case ActionGlyph.Cancel:
                g.DrawLine(pen, -6, -6, 6, 6);
                g.DrawLine(pen, -6, 6, 6, -6);
                break;
            case ActionGlyph.Remove:
                g.DrawLine(pen, -8, -5, 8, -5);
                g.DrawLine(pen, -3, -8, 3, -8);
                g.DrawLines(pen, new Point[] { new(-6, -5), new(-5, 8), new(5, 8), new(6, -5) });
                g.DrawLine(pen, -2, -1, -2, 4);
                g.DrawLine(pen, 2, -1, 2, 4);
                break;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) anim.Dispose();
        base.Dispose(disposing);
    }
}

internal sealed class ActionChip : Control
{
    private readonly System.Windows.Forms.Timer anim = new() { Interval = 16 };
    private bool hovering, pressed;
    private float hoverAnim;
    private PopupTheme theme = PopupTheme.Dark;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    internal PopupTheme Theme
    {
        get => theme;
        set { if (theme != value) { theme = value; Invalidate(); } }
    }

    internal ActionChip(string label)
    {
        Text = label;
        Cursor = Cursors.Hand;
        DoubleBuffered = true;
        TabStop = true;
        AccessibleRole = AccessibleRole.PushButton;
        Font = new Font(PopupTheme.Typeface, 8f, FontStyle.Regular);
        Margin = Padding.Empty;
        anim.Tick += (_, _) => Step();
        UpdateSize();
    }

    private void UpdateSize()
    {
        var text = TextRenderer.MeasureText(Text, Font, Size.Empty, TextFormatFlags.NoPadding);
        Size = new Size(text.Width + LogicalToDeviceUnits(8), Math.Max(text.Height + LogicalToDeviceUnits(6), LogicalToDeviceUnits(22)));
    }

    protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); UpdateSize(); Invalidate(); }
    protected override void OnDpiChangedAfterParent(EventArgs e) { base.OnDpiChangedAfterParent(e); UpdateSize(); Invalidate(); }

    private void Kick()
    {
        if (!UiMotion.Enabled)
        {
            hoverAnim = hovering ? 1f : 0f;
            anim.Stop();
            Invalidate();
            return;
        }
        if (!anim.Enabled) anim.Start();
    }

    private void Step()
    {
        bool moving = UiMotion.StepTowards(ref hoverAnim, hovering ? 1f : 0f, 0.18f);
        Invalidate();
        if (!moving) anim.Stop();
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        base.OnVisibleChanged(e);
        if (!Visible) { anim.Stop(); hovering = pressed = false; hoverAnim = 0f; }
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hovering = true; Kick(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hovering = false; pressed = false; Kick(); }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); if (e.Button == MouseButtons.Left) { pressed = true; Invalidate(); } }
    protected override void OnMouseUp(MouseEventArgs e) { base.OnMouseUp(e); if (pressed) { pressed = false; Invalidate(); } }
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyCode is Keys.Enter or Keys.Space) { e.Handled = true; OnClick(EventArgs.Empty); }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(theme.Canvas);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        float ease = UiMotion.EaseOutCubic(hoverAnim);
        var rect = new Rectangle(0, 0, Math.Max(2, Width - 1), Math.Max(2, Height - 1));
        int corner = Math.Min(LogicalToDeviceUnits(7) * 2, Math.Min(rect.Width, rect.Height));
        if (ease > 0.01f || pressed)
        {
            int alpha = (int)MathF.Round((pressed ? 230 : 185) * Math.Max(ease, pressed ? 1f : 0f));
            using var fill = new SolidBrush(Color.FromArgb(alpha, theme.Tint));
            g.FillRoundedRectangle(fill, rect, new Size(corner, corner));
        }
        if (Focused && ShowFocusCues)
        {
            using var pen = new Pen(theme.Accent, 1f);
            g.DrawRoundedRectangle(pen, rect, new Size(corner, corner));
        }
        var color = Enabled ? theme.Accent : theme.Muted;
        TextRenderer.DrawText(g, Text, Font, ClientRectangle, color,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) anim.Dispose();
        base.Dispose(disposing);
    }
}

internal sealed class PopupMenuRenderer(PopupTheme theme) : ToolStripProfessionalRenderer
{
    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e) => e.Graphics.Clear(e.ToolStrip.BackColor);
    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        using var pen = new Pen(theme.Border, 1f);
        e.Graphics.DrawRectangle(pen, 0, 0, e.AffectedBounds.Width - 1, e.AffectedBounds.Height - 1);
    }
    protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }
    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        if (e.ToolStrip is not { } menu) return;
        int inset = menu.LogicalToDeviceUnits(14);
        int y = e.Item.Height / 2;
        using var pen = new Pen(theme.Border);
        e.Graphics.DrawLine(pen, inset, y, e.Item.Width - inset, y);
    }
}
