using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace CleanShare.Desktop;

// Only the arrow loops. Once a real fraction is available the arc follows it
// without predicting progress. A separate save result owns the checkmark.
internal sealed class ReceiveIndicator : Control
{
    private readonly System.Windows.Forms.Timer tick = new() { Interval = 16 };
    private readonly Stopwatch clock = new();
    private readonly PopupTheme theme;
    private readonly bool preview;
    private bool animate;
    private float from, changedAt;
    private float Time => (float)clock.Elapsed.TotalMilliseconds;
    internal bool Saved { get; private set; }
    internal int Percent { get; private set; }

    internal ReceiveIndicator(PopupTheme theme, bool animate, bool preview, int percent, bool saved)
    {
        this.theme = theme;
        this.animate = animate;
        this.preview = preview;
        Saved = saved;
        Percent = saved ? 100 : Math.Clamp(percent, 0, 99);
        from = Percent;
        DoubleBuffered = true;
        TabStop = false;
        BackColor = theme.Canvas;
        AccessibleRole = AccessibleRole.ProgressBar;
        AccessibleName = saved ? "文件已保存" : "接收进度";
        tick.Tick += (_, _) =>
        {
            if (!preview && !UiMotion.Enabled) animate = false;
            if (!animate || Saved && Time >= 480) tick.Stop();
            Invalidate();
        };
    }

    // A new progress view can be inserted into an already visible window.
    // In that case WinForms creates the handle without changing Visible.
    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        UpdateAnimation();
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        base.OnVisibleChanged(e);
        UpdateAnimation();
    }

    private void UpdateAnimation()
    {
        if (IsHandleCreated && Visible && animate)
        {
            clock.Start();
            if (!Saved || Time < 480) tick.Start();
        }
        else
        {
            clock.Stop();
            tick.Stop();
        }
    }

    private float Displayed(float time) => !animate ? Percent :
        from + (Percent - from) * UiMotion.EaseOutCubic((time - changedAt) / 150);

    internal void Complete()
    {
        if (Saved || IsDisposed) return;
        from = Displayed(Time);
        Percent = 100;
        changedAt = 0;
        Saved = true;
        AccessibleName = "文件已保存";
        clock.Reset();
        UpdateAnimation();
        Invalidate();
    }

    internal void Report(int percent)
    {
        if (Saved || IsDisposed || percent <= Percent) return;
        float time = Time;
        from = Displayed(time);
        changedAt = time;
        Percent = Math.Min(99, percent);
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TranslateTransform(Width / 2f, Height / 2f);
        g.ScaleTransform(Height / 64f, Height / 64f);
        float time = Time;
        var ring = new RectangleF(-28, -28, 56, 56);
        using var track = new Pen(theme.Secondary, 3);
        float finish = !Saved ? 0 : !animate ? 1 : UiMotion.EaseOutCubic(time / 180);
        using var ink = new Pen(UiMotion.Lerp(theme.Accent, theme.Success, finish), 3.6f)
        {
            StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round
        };
        g.DrawEllipse(track, ring);
        if (Saved && finish >= 1)
        {
            g.DrawEllipse(ink, ring);
            float part = animate ? UiMotion.EaseOutCubic((time - 180) / 300) : 1;
            if (part <= 0) return;
            float first = Math.Min(1, part * 3);
            g.DrawLine(ink, -11, 0, -11 + 7 * first, 7 * first);
            if (part > 1f / 3)
            {
                float second = (part * 3 - 1) / 2;
                g.DrawLine(ink, -4, 7, -4 + 16 * second, 7 - 16 * second);
            }
            return;
        }

        float phase = animate ? time % 1200 / 1200 : 0;
        if (Percent == 0 && animate) g.DrawArc(ink, ring, -90 + phase * 360, 78);
        else if (Percent > 0) g.DrawArc(ink, ring, -90, Math.Max(.5f, Displayed(time) * 3.6f));
        ink.Width = 3;
        if (Saved) ink.Color = Color.FromArgb((int)(255 * (1 - finish)), ink.Color);
        float y = animate ? -2 * MathF.Cos(phase * MathF.Tau) : 0;
        g.DrawLine(ink, 0, -12 + y, 0, 4 + y);
        g.DrawLines(ink, new PointF[] { new(-6, -2 + y), new(0, 4 + y), new(6, -2 + y) });
        g.DrawLines(ink, new PointF[] { new(-11, 6), new(-11, 11), new(11, 11), new(11, 6) });
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) tick.Dispose();
        base.Dispose(disposing);
    }
}
