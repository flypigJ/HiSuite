using System.Runtime.InteropServices;

namespace CleanShare.Desktop;

// Same compact, tray-anchored surface as CommShare. Each view is measured once
// at the target DPI. A short display scrolls the content, never the desktop.
internal abstract partial class SharePopup : Form
{
    internal const int LogicalWidth = 256;
    protected PopupTheme theme;
    private Panel scroll = new() { TabStop = false };
    private readonly ToolTip hints = new() { AutoPopDelay = 10000, InitialDelay = 480 };
    private Rectangle area;
    private Point anchor;
    private bool anchored, top;
    private bool building, ready;
    private int height;
    private int pageWidth;
    private Panel content = new();
    private readonly List<(Control Control, int Height, int Gap)> blocks = [];
    private Panel? card;
    private int cardY;
    private ShareRow? last;
    private readonly bool offscreen;
    private readonly PopupDismissal? outside;
    private int interacting;

    protected int D(int x) => LogicalToDeviceUnits(x);
    protected int InnerWidth => pageWidth - D(24);
    protected bool IsPreview => offscreen;
    protected bool Interacting => interacting > 0;

    protected override CreateParams CreateParams
    {
        get
        {
            // One back buffer for the viewport AND its child HWNDs. A form's
            // DoubleBuffered flag alone only covers its own background.
            const int composited = 0x02000000;
            var parameters = base.CreateParams;
            parameters.ExStyle |= composited;
            return parameters;
        }
    }

    protected SharePopup(PopupTheme colors, bool preview, bool dismiss = false)
    {
        theme = colors;
        offscreen = preview;
        StartPosition = FormStartPosition.Manual;
        ShowInTaskbar = false;
        FormBorderStyle = FormBorderStyle.None;
        ControlBox = false;
        TopMost = !preview;
        AutoScaleMode = AutoScaleMode.None;
        DoubleBuffered = true;
        Font = new Font(PopupTheme.Typeface, 9f);
        BackColor = colors.Canvas;
        MaximizeBox = MinimizeBox = false;
        Text = "华为分享";
        ClientSize = new Size(D(LogicalWidth), D(242));
        Controls.Add(scroll);
        scroll.Controls.Add(content);
        if (preview) Location = new Point(-16000, -16000);
        if (dismiss && !preview)
        {
            outside = new PopupDismissal(this, () => { if (interacting == 0) DismissAnimated(); });
        }
        animation.Tick += (_, _) => AdvanceMotion();
        VisibleChanged += (_, _) =>
        {
            if (!Visible) StopMotion();
            outside?.Watch(Visible && interacting == 0);
        };
        DpiChanged += (_, _) =>
        {
            if (ready && !IsDisposed) BeginInvoke(() => { if (!IsDisposed) Render(); });
        };
    }

    internal T Dialog<T>(Func<T> show)
    {
        interacting++;
        outside?.Watch(false);
        try { return show(); }
        finally
        {
            interacting--;
            if (!IsDisposed) outside?.Watch(Visible && interacting == 0);
        }
    }

    internal void FitTo(Rectangle workArea, Point icon, bool replace = false)
    {
        area = workArea;
        anchor = icon;
        top = icon.Y < area.Top + area.Height / 2;
        anchored = true;
        Render(change: replace ? PageChange.Replace : PageChange.None);
    }

    private Point Placement(Size size)
    {
        int gap = D(8);
        int x = Math.Clamp(anchor.X - size.Width / 2, area.Left + gap, Math.Max(area.Left + gap, area.Right - size.Width - gap));
        int y = top ? anchor.Y + gap : anchor.Y - size.Height - gap;
        return new(x, Math.Clamp(y, area.Top + gap, Math.Max(area.Top + gap, area.Bottom - size.Height - gap)));
    }

    internal void Present(Point? icon = null, bool replace = false)
    {
        bool reopening = IsExiting;
        if (reopening) Hide();
        if (!offscreen || PreviewAtTray)
        {
            var screen = icon is { } p ? Screen.FromPoint(p) : Screen.PrimaryScreen!;
            var bounds = screen.WorkingArea;
            FitTo(bounds, icon ?? new Point(bounds.Right - D(8), bounds.Bottom), replace && !reopening);
        }
        else Render(change: replace && !reopening ? PageChange.Replace : PageChange.None);
        if (!Visible || reopening) ShowAnimated();
        if (!ShowWithoutActivation && !offscreen) { SetForegroundWindow(Handle); Activate(); }
    }

    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(nint handle);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        PopupControls.ApplyWindowFrame(this, theme);
    }

    internal void ApplyTheme(PopupTheme newTheme)
    {
        theme = newTheme;
        PopupControls.ApplyWindowFrame(this, theme);
        Render();
    }

    protected abstract void Compose();
    protected virtual bool IsRouteView => false;

    protected void Render(bool keepScroll = false, PageChange change = PageChange.None)
    {
        if (IsDisposed || Disposing || building || IsExiting) return;
        // Discovery callbacks can arrive during the very first
        // paint. Apply their latest state once, without restarting the entrance.
        if (DeferringRefresh && change == PageChange.None) { refreshAfterPage = true; return; }
        EndPageTransition();
        using var before = change != PageChange.None && Visible && ready && MotionEnabled
            ? CapturePage(scroll, change) : null;
        building = true;
        int offset = keepScroll ? -scroll.AutoScrollPosition.Y : 0;
        // Keep the old viewport intact until its replacement has real child
        // handles, its final scroll position and a complete first frame.
        Panel previous = scroll;
        scroll = new Panel { TabStop = false, BackColor = theme.Canvas };
        SuspendLayout();
        scroll.SuspendLayout();
        try
        {
            ready = true;
            if (!anchored) area = Screen.FromControl(this).WorkingArea;
            int width = Math.Max(D(180), Math.Min(D(LogicalWidth), area.Width - D(16)));
            int maxHeight = Math.Max(D(100), area.Height - D(16));
            BackColor = theme.Canvas;
            hints.RemoveAll();
            Build(width);
            if (height > maxHeight)
            {
                content.Dispose();
                hints.RemoveAll();
                Build(width - Math.Max(D(18), SystemInformation.VerticalScrollBarWidth));
            }
            var size = new Size(width, Math.Min(maxHeight, height));
            scroll.Bounds = new Rectangle(new Point(-width, 0), size);
            scroll.Controls.Add(content);
            scroll.AutoScrollMinSize = new Size(0, height);
            scroll.AutoScroll = height > maxHeight;
            Controls.Add(scroll);
        }
        finally
        {
            scroll.ResumeLayout(true);
            ResumeLayout(true);
            building = false;
        }
        if (scroll.AutoScroll) scroll.AutoScrollPosition = new(0, offset);
        DisplayPage(previous, before, change);
    }

    private void ShowViewport()
    {
        FitFrame(scroll.Size);
        scroll.Visible = true;
        scroll.BringToFront();
        scroll.Location = Point.Empty;
        if (Visible) PaintWindowTree();
    }

    private void Build(int width)
    {
        pageWidth = width;
        content = new Panel { Width = width, TabStop = false, BackColor = theme.Canvas };
        height = D(12);
        blocks.Clear();
        card = null;
        Compose();
        EndCard();
        foreach ((var control, int h, int gap) in blocks)
        {
            height += D(gap);
            control.Bounds = new Rectangle(D(12), height, InnerWidth, h);
            content.Controls.Add(control);
            height += h;
        }
        content.Height = height += D(12);
    }

    protected void Block(Control child, int pixelHeight, int gap = 8)
    {
        EndCard();
        blocks.Add((child, pixelHeight, blocks.Count == 0 ? 0 : gap));
    }

    protected record Tool(string Icon, string Name, Action Invoke, bool Badge = false, bool Enabled = true,
        Action<HeaderAction>? Setup = null);

    protected void Heading(string title, Action? back = null, params Tool[] actions)
        => HeadingWithDetail(title, "", back, actions);

    private void HeadingWithDetail(string title, string detail, Action? back, params Tool[] actions)
    {
        var header = new Panel { TabStop = false };
        int x = 0, right = InnerWidth;
        void IconAt(Tool item, int pos)
        {
            var button = new HeaderAction(theme, item.Icon, item.Name, item.Invoke, item.Badge)
                { Bounds = new Rectangle(pos, 0, D(26), D(22)), Enabled = item.Enabled };
            item.Setup?.Invoke(button);
            hints.SetToolTip(button, item.Name);
            header.Controls.Add(button);
        }
        if (back != null) { IconAt(new("\uE72B", "返回", back), -D(4)); x = D(19); }
        foreach (var action in actions.Reverse()) { right -= D(26); IconAt(action, right); }
        if (detail.Length > 0)
        {
            var caption = new CenteredLabel(detail, 8.25f)
            {
                AutoSize = false, TextAlign = ContentAlignment.MiddleRight, ForeColor = theme.Muted
            };
            int width = Math.Min(Math.Max(0, right - D(72)), caption.PreferredWidth + D(4));
            right -= width;
            caption.Bounds = new Rectangle(right, 0, width, D(22));
            header.Controls.Add(caption);
        }
        header.Controls.Add(new CenteredLabel(title, 11.25f, true)
        {
            AutoSize = false, TextAlign = ContentAlignment.MiddleLeft, ForeColor = theme.Text,
            Bounds = new Rectangle(x, 0, Math.Max(D(8), right - x), D(22))
        });
        Block(header, D(22));
    }

    protected ShareRow Identity(string icon, string name, string detail, Action? click = null, bool online = false)
    {
        var row = new ShareRow(theme, icon, name, detail, click, click == null ? RowEnd.None : RowEnd.Down,
            header: true, connected: online);
        hints.SetToolTip(row, name + "\n" + detail);
        Block(row, D(32), 6);
        return row;
    }

    protected void StartCard()
    {
        EndCard();
        card = new Panel { BackColor = theme.Card, TabStop = false };
        PopupControls.RoundSurface(card, 11);
        cardY = D(4);
        last = null;
    }

    protected ShareRow Row(string icon, string title, string hint = "", Action? click = null, RowEnd end = RowEnd.None,
        bool selected = false, string suffix = "", Color? status = null, int size = 0)
    {
        if (card == null) StartCard();
        if (last != null) last.Separator = true;
        var row = new ShareRow(theme, icon, title, hint, click, end, selected, suffix: suffix, suffixColor: status)
        {
            Bounds = new Rectangle(D(6), cardY, InnerWidth - D(12), D(size > 0 ? size : hint.Length == 0 ? 36 : 44))
        };
        hints.SetToolTip(row, title + (hint.Length > 0 ? "\n" + hint : "") + (suffix.Length > 0 ? "\n" + suffix : ""));
        card!.Controls.Add(row);
        last = row;
        cardY += row.Height;
        return row;
    }

    protected void EndCard()
    {
        if (card == null) return;
        var block = card;
        card = null;
        Block(block, cardY + D(4));
    }

    protected Label Note(string text, Color? ink = null, int minLines = 1)
    {
        var label = new CenteredLabel(text, 8.5f) { AutoSize = false, ForeColor = ink ?? theme.Muted, AutoEllipsis = true };
        var measured = TextRenderer.MeasureText(text, label.Font, new Size(InnerWidth - D(4), 0),
            TextFormatFlags.WordBreak | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
        hints.SetToolTip(label, text);
        Block(label, Math.Max(D(minLines * 16), Math.Min(D(84), measured.Height + D(2))), 6);
        return label;
    }

    // Pending, cancelled and failed sign-ins share the same two-line slot.
    protected void ReceiverStatus(string text)
    {
        var label = new CenteredLabel(text, 8.5f) { AutoSize = false, ForeColor = theme.Muted, AutoEllipsis = true };
        hints.SetToolTip(label, text);
        Block(label, D(36), 6);
    }

    protected TextBox Field(string caption, string value, int max)
    {
        var box = new Panel { TabStop = false, BackColor = theme.Card };
        PopupControls.RoundSurface(box, 11);
        box.Controls.Add(new CenteredLabel(caption, 8f)
        {
            AutoSize = false, ForeColor = theme.Muted, TextAlign = ContentAlignment.MiddleLeft,
            Bounds = new Rectangle(D(8), D(4), InnerWidth - D(16), D(16))
        });
        var edit = new TextBox
        {
            BorderStyle = BorderStyle.None, Font = new Font(PopupTheme.Typeface, 9.25f), Text = value, MaxLength = max,
            AccessibleName = caption, BackColor = theme.Card, ForeColor = theme.Text,
            Bounds = new Rectangle(D(11), D(21), InnerWidth - D(22), D(18))
        };
        box.Controls.Add(edit);
        Block(box, D(46));
        return edit;
    }

    protected ActionButton FooterButton(string text, Action click, bool enabled = true, bool destructive = false)
    {
        var button = new ActionButton(text, destructive ? ActionGlyph.Stop : ActionGlyph.Standard) { Theme = theme, Dock = DockStyle.None, Enabled = enabled };
        button.Click += (_, _) => click();
        Block(button, D(ActionButton.StopHeight));
        return button;
    }

    protected void Pair(string first, ActionGlyph a, Action onFirst, string second, ActionGlyph b, Action onSecond)
        => Actions((first, a, onFirst), (second, b, onSecond));

    protected void ReceiveActions(Action? accept, Action? decline, Action later)
        => Actions(("接收", ActionGlyph.Accept, accept), ("拒绝", ActionGlyph.Decline, decline), ("稍后", ActionGlyph.Later, later));

    private void Actions(params (string Label, ActionGlyph Glyph, Action? Invoke)[] items)
    {
        var bar = new Panel { TabStop = false };
        int gap = D(items.Length == 2 ? 8 : 6);
        int width = (InnerWidth - gap * (items.Length - 1)) / items.Length;
        int x = 0;
        foreach (var (label, glyph, invoke) in items)
        {
            var button = new ActionButton(label, glyph)
                { Dock = DockStyle.None, MinimumSize = Size.Empty, Bounds = new Rectangle(x, 0, width, D(ActionButton.RowHeight)), Theme = theme, Enabled = invoke != null };
            if (invoke != null) button.Click += (_, _) => invoke();
            bar.Controls.Add(button);
            x += width + gap;
        }
        Block(bar, D(ActionButton.RowHeight));
    }

    protected ProgressLine Progress(int percent, bool done = false)
    {
        var line = new ProgressLine(theme, done) { Percent = percent };
        Block(line, D(4));
        return line;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { StopMotion(); outside?.Dispose(); animation.Dispose(); hints.Dispose(); }
        base.Dispose(disposing);
    }
}

internal sealed class ProgressLine(PopupTheme colors, bool done) : Control
{
    internal int Percent;
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(colors.Secondary);
        using var fill = new SolidBrush(done ? colors.Success : colors.Primary);
        e.Graphics.FillRectangle(fill, 0, 0, Width * Math.Clamp(Percent, 0, 100) / 100, Height);
    }
}
