
namespace CleanShare.Desktop;

internal abstract partial class SharePopup
{
    private static bool Fits(Graphics graphics, string text, Font font, int width) =>
        TextRenderer.MeasureText(graphics, text, font, new Size(int.MaxValue, int.MaxValue),
            TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix).Width <= width;

    protected (ReceiveIndicator Ring, Label Caption, ActionButton Action) ReceiveStatus(
        int percent, bool saved, string text, Action onAction)
    {
        int h = D(ActionButton.RowHeight);
        int buttonWidth = Math.Min(D(72), Math.Max(D(56), InnerWidth / 3));
        var panel = new Panel { TabStop = false };
        var ring = new ReceiveIndicator(theme, MotionEnabled, IsPreview, percent, saved)
        {
            Bounds = new Rectangle(0, 0, h, h)
        };
        var caption = new ReceiveCaption(theme)
        {
            AutoSize = false, Text = text, UseMnemonic = false, AutoEllipsis = true,
            ForeColor = theme.Text, Font = new Font(PopupTheme.Typeface, 8.5f),
            TextAlign = ContentAlignment.MiddleLeft,
            Bounds = new Rectangle(h + D(6), 0, InnerWidth - h - buttonWidth - D(10), h)
        };
        var action = new ActionButton(saved ? "打开目录" : "取消", saved ? ActionGlyph.Standard : ActionGlyph.Stop)
        {
            Dock = DockStyle.None, MinimumSize = Size.Empty, Theme = theme,
            Bounds = new Rectangle(InnerWidth - buttonWidth, D(2), buttonWidth, h - D(4))
        };
        action.Click += (_, _) => onAction();
        panel.Controls.AddRange([ring, caption, action]);
        Block(panel, h);
        return (ring, caption, action);
    }

    private sealed class ReceiveCaption(PopupTheme colors) : Label
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            const TextFormatFlags flags = TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter |
                TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis;
            int split = Text.IndexOf('\n');
            if (split < 0)
            {
                TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, colors.Text, flags);
                return;
            }
            var line = new Rectangle(0, 0, Width, Height / 2);
            string title = Text[..split], detail = Text[(split + 1)..];
            if (title.Contains('%') && !Fits(e.Graphics, title, Font, Width))
                title = title.Split('·').First(p => p.Contains('%')).Trim();
            TextRenderer.DrawText(e.Graphics, title, Font, line, colors.Text, flags);
            line.Y = line.Height;
            if (detail.Contains('/') && !Fits(e.Graphics, detail, Font, Width))
                detail = detail.Split('/')[0].Trim();
            TextRenderer.DrawText(e.Graphics, detail, Font, line, colors.Muted, flags);
        }
    }
}
