using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace CleanShare.Desktop;

internal abstract partial class SharePopup
{
    protected enum PageChange { None, Forward, Back, Replace, Route }
    private enum Motion { Idle, Enter, Exit, Page }
    private readonly System.Windows.Forms.Timer animation = new() { Interval = 15 };
    private readonly Stopwatch elapsed = new();
    private Motion motion;
    private PageLayer? layer;
    private bool refreshAfterPage;
    private Point rest;
    private double exitOpacity;
    private int duration;

    // Offscreen window checks opt in, independently of the desktop setting.
    [System.ComponentModel.DefaultValue(false)]
    internal bool PreviewMotion { get; set; }
    [System.ComponentModel.DefaultValue(false)]
    internal bool PreviewAtTray { get; set; }
    protected bool MotionEnabled => offscreen ? PreviewMotion : UiMotion.Enabled;
    internal bool IsExiting => motion == Motion.Exit;
    private bool DeferringRefresh => motion == Motion.Page || motion == Motion.Enter && IsRouteView;
    internal bool InMotion => motion != Motion.Idle;

    protected void EndPageTransition()
    {
        if (motion == Motion.Page) StopMotion();
    }

    private void FitFrame(Size size)
    {
        // Set the size and position atomically to keep the tray edge fixed.
        rest = anchored && (!offscreen || PreviewAtTray) ? Placement(size) : motion == Motion.Enter ? rest : Location;
        var bounds = new Rectangle(motion == Motion.Enter ? Location : rest, size);
        if (Bounds != bounds) Bounds = bounds;
    }

    private void ShowAnimated()
    {
        // Show creates native child windows. Until their first WM_PAINT the
        // layered window contains uninitialised rectangles, even at low alpha.
        bool animate = MotionEnabled;
        Opacity = 0;
        if (!Visible) Show();
        if (!Visible) return;
        PaintWindowTree();
        rest = Location;
        if (animate) StartMotion(Motion.Enter, 170);
        else Opacity = 1;
        outside?.Watch(interacting == 0);
    }

    // Control.Refresh calls UpdateWindow only on the parent. A layered popup
    // must flush the entire native child tree before making any of it visible.
    private void PaintWindowTree()
    {
        const uint invalidate = 1, erase = 4, allChildren = 0x80, updateNow = 0x100;
        if (!RedrawWindow(Handle, 0, 0, invalidate | erase | allChildren | updateNow)) scroll.Refresh();
    }

    [DllImport("user32.dll")]
    private static extern bool RedrawWindow(nint window, nint rect, nint region, uint flags);

    internal void DismissAnimated()
    {
        if (!Visible || IsExiting) return;
        if (!MotionEnabled) { Hide(); return; }
        exitOpacity = Opacity;
        EndPageTransition();
        refreshAfterPage = false;
        outside?.Watch(false);
        scroll.Enabled = false;
        rest = Location;
        StartMotion(Motion.Exit, 125);
    }

    private void StartMotion(Motion kind, int milliseconds)
    {
        motion = kind;
        duration = milliseconds;
        elapsed.Restart();
        PaintMotion(0);
        animation.Start();
    }

    private void AdvanceMotion()
    {
        float t = MotionEnabled ? Math.Min(1, (float)elapsed.Elapsed.TotalMilliseconds / duration) : 1;
        PaintMotion(t);
    }

    internal void SeekPreview(float progress)
    {
        if (!offscreen || !InMotion) throw new InvalidOperationException("No active preview transition.");
        animation.Stop();
        PaintMotion(Math.Clamp(progress, 0, 1));
    }

    private void PaintMotion(float t)
    {
        if (t >= 1)
        {
            if (IsExiting) Hide();
            else
            {
                bool refresh = refreshAfterPage;
                StopMotion();
                if (refresh && Visible) Render(keepScroll: true);
            }
            return;
        }
        float k = UiMotion.EaseOutCubic(t);
        if (motion == Motion.Page && layer != null)
        {
            layer.PrepareFrame(t + t * t * (1 - t));
            FitFrame(layer.InterpolatedSize);
            layer.Refresh();
            return;
        }
        float shift = IsExiting ? t * t : 1 - k;
        Location = new Point(rest.X, rest.Y + (int)Math.Round((top ? -1 : 1) * D(10) * shift));
        Opacity = IsExiting ? exitOpacity * (1 - t * t) : k;
    }

    private void StopMotion()
    {
        if (!InMotion) return;
        animation.Stop();
        elapsed.Reset();
        motion = Motion.Idle;
        refreshAfterPage = false;
        if (layer != null)
        {
            layer.PrepareFrame(1);
            FitFrame(scroll.Size);
            if (Visible) layer.Refresh();
            ShowViewport();
            layer.Dispose();
            layer = null;
        }
        else
        {
            Location = rest;
            Opacity = 1;
            scroll.Enabled = true;
        }
    }

    private sealed record RouteLayout(ShareRow? Peer, Label? Status, ActionButton? Button, ShareRow? Selected)
    {
        internal static RouteLayout? Read(Panel viewport)
        {
            if (viewport.AutoScroll || viewport.Controls.Count == 0) return null;
            var items = viewport.Controls[0].Controls;
            var selected = items.OfType<Panel>().SelectMany(card => card.Controls.OfType<ShareRow>())
                .FirstOrDefault(row => row.HasCheck);
            return new(items.OfType<ShareRow>().FirstOrDefault(), items.OfType<Label>().FirstOrDefault(),
                items.OfType<ActionButton>().LastOrDefault(), selected);
        }

        internal Point Marker
        {
            get
            {
                if (Selected?.Parent is not { } card) return Point.Empty;
                var point = Selected.CheckCenter;
                point.Offset(card.Left + Selected.Left, card.Top + Selected.Top);
                return point;
            }
        }
    }

    private PageFrame? CapturePage(Panel viewport, PageChange change)
    {
        var route = change == PageChange.Route ? RouteLayout.Read(viewport) : null;
        if (route?.Selected != null) route.Selected.OmitCheck = true;
        // Capture only the viewport, never a potentially very long scrollable list.
        Bitmap? image = null;
        try
        {
            image = new Bitmap(viewport.Width, viewport.Height, PixelFormat.Format32bppRgb);
            viewport.DrawToBitmap(image, new Rectangle(Point.Empty, image.Size));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or
            System.Runtime.InteropServices.ExternalException or OutOfMemoryException)
        {
            // A control that cannot print its viewport must not prevent navigation.
            image?.Dispose();
            return null;
        }
        finally
        {
            if (route?.Selected != null) route.Selected.OmitCheck = false;
        }
        return new PageFrame(image, route);
    }

    private void DisplayPage(Panel previous, PageFrame? before, PageChange change)
    {
        // Pending items can add or remove rows. Their final height is only
        // known after layout. Ordinary home updates keep the same size.
        bool resize = before == null && change is PageChange.None or PageChange.Route &&
            Visible && IsRouteView && previous.Size != scroll.Size;
        using var resized = resize ? CapturePage(previous, PageChange.Route) : null;
        if (resize) { before = resized; change = PageChange.Route; }
        if (before != null && motion == Motion.Enter) StopMotion();
        using var after = before == null ? null : CapturePage(scroll, change);
        if (before == null || after == null)
        {
            ShowViewport();
            previous.Dispose();
            return;
        }
        layer = new PageLayer(before, after, change, D(30), theme);
        Controls.Add(layer);
        layer.BringToFront();
        layer.Refresh();
        scroll.Visible = false;
        // Disposing a large tree of native controls can take a frame or more.
        // Only start the clock once the old page has finished releasing them.
        previous.Dispose();
        if (!MotionEnabled)
        {
            motion = Motion.Page;
            StopMotion();
            return;
        }
        StartMotion(Motion.Page, change switch
        {
            PageChange.Route or PageChange.Replace => 180,
            _ => 205
        });
    }

    private sealed class PageFrame(Bitmap image, RouteLayout? route) : IDisposable
    {
        private Bitmap? pixels = image;
        internal Bitmap Take() { var value = pixels!; pixels = null; return value; }
        internal RouteLayout? Route => route;
        public void Dispose() => pixels?.Dispose();
    }

    // No layout, focus changes, or business actions occur inside a transition.
    // Draw both pages at native resolution and redraw the shared avatar at its
    // intermediate size from the source photo rather than stretching the page.
    private sealed class PageLayer : Control
    {
        private readonly Bitmap from, to;
        private readonly Bitmap? routeFrame;
        private readonly Rectangle peer, status, buttonText;
        private readonly Point checkFrom, checkTo;
        private readonly Color accent;
        private readonly int dpi;
        private readonly PageChange direction;
        private readonly int distance, footer;
        private float progress;
        internal void PrepareFrame(float value)
        {
            progress = value;
            if (routeFrame == null) return;
            // Compose first. While Windows resizes the popup its paint
            // handler only needs to copy an already complete bitmap.
            using var g = Graphics.FromImage(routeFrame);
            g.Clear(BackColor);
            DrawRoute(g, InterpolatedSize.Height);
        }
        private int At(int a, int b) => a + (int)Math.Round((b - a) * progress);
        internal Size InterpolatedSize => new(At(from.Width, to.Width), At(from.Height, to.Height));

        internal PageLayer(PageFrame before, PageFrame after, PageChange change, int distance, PopupTheme colors)
        {
            from = before.Take();
            to = after.Take();
            if (before.Route?.Button is { } oldButton && after.Route?.Button is { } newButton)
            {
                footer = Math.Min(from.Height - oldButton.Top, to.Height - newButton.Top);
                if (oldButton.Bounds == newButton.Bounds && oldButton.Text != newButton.Text)
                    buttonText = Rectangle.Inflate(newButton.Bounds, -newButton.Height / 2, -newButton.Height / 8);
            }
            if (before.Route?.Peer is { } oldPeer && after.Route?.Peer is { } newPeer && oldPeer.Bounds == newPeer.Bounds &&
                (oldPeer.Text != newPeer.Text || oldPeer.Hint != newPeer.Hint))
                peer = new Rectangle(newPeer.Left, newPeer.Top,
                    newPeer.Width - newPeer.LogicalToDeviceUnits(26), newPeer.Height);
            if (before.Route?.Status is { } oldStatus && after.Route?.Status is { } newStatus &&
                oldStatus.Bounds == newStatus.Bounds && oldStatus.Text != newStatus.Text)
                status = newStatus.Bounds;
            checkFrom = before.Route?.Marker ?? Point.Empty;
            checkTo = after.Route?.Marker ?? Point.Empty;
            dpi = after.Route?.Selected?.DeviceDpi ?? before.Route?.Selected?.DeviceDpi ?? 96;
            accent = colors.Accent;
            direction = change;
            this.distance = distance;
            TabStop = false;
            BackColor = colors.Canvas;
            SetStyle(ControlStyles.Opaque, true);
            if (direction == PageChange.Route)
            {
                Size = new Size(Math.Max(from.Width, to.Width), Math.Max(from.Height, to.Height));
                routeFrame = new Bitmap(Width, Height, PixelFormat.Format32bppRgb);
                PrepareFrame(0);
            }
            else
            {
                Dock = DockStyle.Fill;
                DoubleBuffered = true;
                SetStyle(ControlStyles.ResizeRedraw, true);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            if (routeFrame != null)
            {
                g.DrawImageUnscaled(routeFrame, 0, 0);
                return;
            }
            g.Clear(BackColor);
            bool back = direction == PageChange.Back;
            int edge = back ? At(0, Width) : At(Width, 0);
            var behind = back ? to : from;
            var front = back ? from : to;
            var clip = g.Save();
            g.SetClip(new Rectangle(0, 0, edge, Height), CombineMode.Intersect);
            g.DrawImageUnscaled(behind, (edge - Width) / 4, 0);
            using var dim = new SolidBrush(Color.FromArgb((int)(32f * (Width - edge) / Width), Color.Black));
            g.FillRectangle(dim, ClientRectangle);
            var strip = new Rectangle(edge - distance / 3, 0, distance / 3, Height);
            using var shadow = new LinearGradientBrush(strip, Color.Transparent,
                Color.FromArgb(Math.Min(32, (Width - edge) * 32 / strip.Width), Color.Black), LinearGradientMode.Horizontal);
            g.FillRectangle(shadow, strip);
            g.Restore(clip);
            g.DrawImageUnscaled(front, edge, 0);
        }

        private void DrawRoute(Graphics g, int height)
        {
            // Keep the shared rows at native scale. The bottom action follows
            // the tray edge while the status area above it expands or shrinks.
            int body = height - footer;
            void Draw(Bitmap image, ImageAttributes? attributes)
            {
                int h = Math.Min(body, image.Height - footer);
                g.DrawImage(image, new Rectangle(0, 0, Width, h), 0, 0, Width, h, GraphicsUnit.Pixel, attributes);
                if (footer > 0)
                    g.DrawImage(image, new Rectangle(0, body, Width, footer), 0, image.Height - footer,
                        Width, footer, GraphicsUnit.Pixel, attributes);
            }
            Draw(from, null);
            using var blend = new ImageAttributes();
            blend.SetColorMatrix(new ColorMatrix { Matrix33 = progress });
            Draw(to, blend);
            if (height > to.Height)
            {
                using var fill = new SolidBrush(Color.FromArgb((int)(255 * progress), BackColor));
                g.FillRectangle(fill, 0, to.Height - footer, Width, height - to.Height);
            }
            SlideText(peer);
            SlideText(status);
            SlideText(buttonText);
            if (!checkFrom.IsEmpty || !checkTo.IsEmpty)
            {
                var center = checkFrom.IsEmpty ? checkTo : checkTo.IsEmpty ? checkFrom :
                    new Point(At(checkFrom.X, checkTo.X), At(checkFrom.Y, checkTo.Y));
                g.SmoothingMode = SmoothingMode.AntiAlias;
                ShareRow.DrawCheck(g, center, dpi, accent);
            }
            void SlideText(Rectangle bounds)
            {
                if (bounds.IsEmpty) return;
                // Clip moving lines so two names or messages never overprint.
                var saved = g.Save();
                g.SetClip(bounds, CombineMode.Intersect);
                int travel = checkTo.Y >= checkFrom.Y ? bounds.Height : -bounds.Height;
                var position = bounds;
                position.Offset(0, At(0, -travel));
                DrawLine(from, progress);
                position.Offset(0, travel);
                DrawLine(to, 1 - progress);
                g.Restore(saved);
                void DrawLine(Bitmap image, float displacement)
                {
                    if (displacement >= 1) return;
                    g.DrawImage(image, position, bounds, GraphicsUnit.Pixel);
                    if (displacement <= 0) return;
                    // Soften the clipped edge of each moving line without
                    // fading the card, the chevron or the surrounding frame.
                    Color background = bounds == buttonText ? image.GetPixel(bounds.Left, bounds.Top) : BackColor;
                    using var shade = new SolidBrush(Color.FromArgb((int)(255 * displacement), background));
                    g.FillRectangle(shade, position);
                }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { routeFrame?.Dispose(); from.Dispose(); to.Dispose(); }
            base.Dispose(disposing);
        }
    }
}
