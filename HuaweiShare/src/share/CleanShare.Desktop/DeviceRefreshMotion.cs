using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace CleanShare.Desktop;

internal sealed partial class HeaderAction
{
    private long refreshOrigin;

    internal void SpinDuringRefresh(long start)
    {
        refreshOrigin = start;
        AccessibleDescription = "正在刷新设备";
        var timer = new System.Windows.Forms.Timer { Interval = 20 };
        timer.Tick += (_, _) => Invalidate();
        HandleCreated += (_, _) => timer.Enabled = Visible;
        VisibleChanged += (_, _) => timer.Enabled = Visible && IsHandleCreated;
        HandleDestroyed += (_, _) => timer.Stop();
        Disposed += (_, _) => timer.Dispose();
    }

    private bool DrawRefreshSpinner(Graphics g)
    {
        if (refreshOrigin == 0) return false;
        float angle = (float)(Stopwatch.GetElapsedTime(refreshOrigin).TotalMilliseconds % 900 * 360 / 900);
        var state = g.Save();
        g.TranslateTransform(Width / 2f, Height / 2f);
        g.RotateTransform(angle);
        g.ScaleTransform(DeviceDpi / 96f, DeviceDpi / 96f);
        using var pen = new Pen(theme.Accent, 1.4f)
            { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        g.DrawArc(pen, -6, -6, 12, 12, -20, 290);
        g.DrawLines(pen, new PointF[] { new(-2.4f, -8.4f), new(0, -6), new(-2.4f, -3.6f) });
        g.Restore(state);
        return true;
    }
}

internal sealed partial class ShareRow
{
    internal void RevealAfterRefresh()
    {
        // The popup may measure twice. Only start the transition for rows actually mounted.
        HandleCreated += Start;
        void Start(object? sender, EventArgs e)
        {
            HandleCreated -= Start;
            selection.Start(motionEnabled: true);
        }
    }

    private void DrawRefreshReveal(Graphics g)
    {
        if (end != RowEnd.None || selection.Progress >= 1) return;
        int alpha = (int)(144 * (1 - UiMotion.EaseOutCubic(selection.Progress)));
        using var veil = new SolidBrush(Color.FromArgb(alpha, theme.Card));
        g.FillRectangle(veil, ClientRectangle);
    }
}
