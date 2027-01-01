using System.Drawing.Drawing2D;

namespace CleanShare.Desktop;

internal static class DeviceArtwork
{
    internal static void DrawDevice(Graphics g, Rectangle area, Color color, bool phone)
    {
        // Snap both edges of the frame to device pixels, including at fractional DPI.
        var state = g.Save();
        g.PixelOffsetMode = PixelOffsetMode.Half;
        int side = (int)Math.Round(area.Width * .86);
        int Scale(double ratio) => Math.Max(1, (int)Math.Round(side * ratio));
        int stroke = Scale(.065), radius = Scale(.14);
        int width = Scale(phone ? .57 : .92), height = phone ? side : Scale(.67);
        int left = area.X + (area.Width - side) / 2;
        int top = area.Y + (area.Height - (phone ? side : Scale(.75))) / 2;
        var frame = new Rectangle(left + (side - width) / 2, top, width, height);
        using var ink = new SolidBrush(color);
        using var outline = new GraphicsPath(FillMode.Alternate);
        outline.AddRoundedRectangle(frame, new Size(2 * radius, 2 * radius));
        int inner = 2 * Math.Max(1, radius - stroke);
        outline.AddRoundedRectangle(Rectangle.Inflate(frame, -stroke, -stroke), new Size(inner, inner));
        g.FillPath(ink, outline);
        if (phone)
        {
            int inset = stroke + Scale(.045);
            using var screen = new SolidBrush(Color.FromArgb(140, color));
            g.FillRoundedRectangle(screen, Rectangle.Inflate(frame, -inset, -inset), new Size(stroke, stroke));
            g.FillRoundedRectangle(ink, new Rectangle(frame.Right - 1, top + Scale(.31), 1 + Scale(.025), Scale(.13)),
                new Size(stroke, stroke));
        }
        else
        {
            var foot = new Rectangle(left, top + Scale(.75) - stroke, side, stroke);
            g.FillRoundedRectangle(ink, foot, new Size(stroke, stroke));
        }
        g.Restore(state);
    }
}
