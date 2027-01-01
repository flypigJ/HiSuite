using System.Runtime.InteropServices;

namespace CleanShare.Desktop;

// A tray click can open a window without granting it foreground activation.
// Watch button *presses* only while a dismissible surface is on screen.
internal sealed class PopupDismissal : IDisposable
{
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 25 };
    private readonly Form window;
    private readonly Action dismiss;
    private int buttons;

    internal PopupDismissal(Form window, Action dismiss)
    {
        this.window = window;
        this.dismiss = dismiss;
        timer.Tick += (_, _) => Observe(Buttons(), Cursor.Position);
    }

    internal void Watch(bool enabled)
    {
        if (enabled == timer.Enabled) return;
        if (enabled) buttons = Buttons();
        timer.Enabled = enabled;
    }

    internal void Observe(int next, Point point)
    {
        int pressed = next & ~buttons;
        buttons = next;
        if (pressed != 0 && timer.Enabled && window.Visible && !window.Bounds.Contains(point)) dismiss();
    }

    private static int Buttons() => (GetAsyncKeyState(1) < 0 ? 1 : 0) |
        (GetAsyncKeyState(2) < 0 ? 2 : 0) | (GetAsyncKeyState(4) < 0 ? 4 : 0);

    [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int key);
    public void Dispose() => timer.Dispose();
}
