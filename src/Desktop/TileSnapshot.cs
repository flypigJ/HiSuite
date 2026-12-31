using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;

namespace CommShare.Desktop;

// The shell is a view. It sends explicit, idempotent requests and never writes
// a route, stops an engine or starts an executable itself.
internal enum TileCommand : byte { Poll, Enable, Disable, Auto, Wifi, Phone, Stop, Open, Art }
internal enum TilePhase : byte { Off, Connecting, Standby, Mobile, Busy, Pair }
internal enum TileWifi : byte { Offline, Online, Limited }

internal readonly record struct TileSnapshot(
    TilePhase Phase, TileWifi Wifi, string Route, string Phone, string Status, SignalFrame Signal, LinkUsage? Usage)
{
    internal bool Ready => Phase is TilePhase.Standby or TilePhase.Mobile;

    internal static TileSnapshot FromWindow(bool started, bool busy, bool paired, bool wifiConnected, bool limited,
        string route, string phone, string status, SignalFrame signal, LinkUsage? usage)
    {
        TilePhase phase = busy ? TilePhase.Busy : !started ? paired ? TilePhase.Off : TilePhase.Pair :
            !signal.Connected ? TilePhase.Connecting : signal.ShowOnTaskbar ? TilePhase.Mobile : TilePhase.Standby;
        TileWifi wifi = !started || !wifiConnected ? TileWifi.Offline : limited ? TileWifi.Limited : TileWifi.Online;
        return new(phase, wifi, route, phone, status, signal, started ? usage : null);
    }

    internal TileCommand Resolve(TileCommand request) => request switch
    {
        TileCommand.Open => TileCommand.Open,
        TileCommand.Enable when Phase == TilePhase.Pair => TileCommand.Open,
        TileCommand.Enable when Phase == TilePhase.Off => TileCommand.Enable,
        TileCommand.Enable when Phase == TilePhase.Standby => TileCommand.Phone,
        TileCommand.Disable when Phase == TilePhase.Mobile && Wifi == TileWifi.Online => TileCommand.Wifi,
        TileCommand.Disable when Phase is TilePhase.Mobile or TilePhase.Connecting => TileCommand.Stop,
        TileCommand.Stop when Ready || Phase == TilePhase.Connecting => TileCommand.Stop,
        TileCommand.Auto or TileCommand.Phone when Ready => request,
        TileCommand.Wifi when Ready && Wifi == TileWifi.Online => TileCommand.Wifi,
        _ => TileCommand.Poll
    };
}

// V2 is a bounded presentation-only frame. UTF-16 strings occupy fixed slots.
// The last 56x32 bytes are the alpha mask from the same firmware renderer as
// the tray. ShellHost only supplies the foreground color for the current theme.
internal sealed class TileFrame
{
    internal const int Width = 56, Height = 32, Mask = 384, Size = Mask + Width * Height;
    private readonly byte[] bytes = new byte[Size];
    private SignalFrame? previous;

    internal ReadOnlyMemory<byte> Render(TileSnapshot state)
    {
        var signal = state.Signal;
        var head = bytes.AsSpan(0, Mask);
        head.Clear();
        head[0] = 2;
        head[1] = (byte)state.Phase;
        head[2] = (byte)state.Wifi;
        head[3] = state.Route switch { "wifi" => 1, "phone" => 2, _ => 0 };
        head[4] = signal.Bars is int bars ? (byte)Math.Clamp(bars, 0, 5) : byte.MaxValue;
        head[5] = signal.ShowOnTaskbar ? (byte)signal.Activity : (byte)0;
        head[6] = SignalArtwork.RadioLabel(signal.Radio, signal.ShowOnTaskbar) switch
            { "2G" => 2, "3G" => 3, "4G" => 4, "5A" => 5, _ => 0 };
        head[7] = signal.ShowOnTaskbar || (state.Ready && signal.Bars.HasValue) ? (byte)1 : (byte)0;
        Put(head.Slice(8, 128), state.Phone);
        Put(head.Slice(136, 128), state.Status);
        Put(head.Slice(264, 40), state.Usage?.Total);
        Put(head.Slice(304, 40), state.Usage is { } up ? LinkUsage.Format(up.Uploaded) : null);
        Put(head.Slice(344, 40), state.Usage is { } down ? LinkUsage.Format(down.Downloaded) : null);
        if (previous != signal)
        {
            bytes.AsSpan(Mask).Clear();
            if (head[7] != 0) RenderMask(signal);
            previous = signal;
        }
        return bytes;
    }

    private static void Put(Span<byte> slot, string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        int length = Math.Min(text.Length, slot.Length / 2 - 1);
        if (length > 0 && char.IsHighSurrogate(text[length - 1])) length--;
        Encoding.Unicode.GetBytes(text.AsSpan(0, length), slot);
    }

    internal const int ArtSize = 64 * 64 + 4 * 40 * 40;

    // Sent once per native view, never once per poll. Keep the exact phone,
    // route strokes and checkmark shared with the app at 2x display resolution.
    internal static byte[] IconSheet()
    {
        byte[] atlas = new byte[ArtSize];
        using var phone = SignalArtwork.LoadGlyph("phone.png");
        DrawAlpha(atlas, 0, 64, 64, (g, box) => PhoneAvatar.DrawGlyph(g, phone, box, Color.White));
        int offset = 64 * 64;
        foreach (string glyph in new[] { "auto", "wifi", "phone", "check" })
        {
            DrawAlpha(atlas, offset, 40, 40, (g, _) =>
            {
                g.TranslateTransform(20, 20);
                g.ScaleTransform(1.6f, 1.6f);
                RouteOption.DrawGlyph(g, glyph, Color.White);
            });
            offset += 40 * 40;
        }
        return atlas;
    }

    private void RenderMask(SignalFrame signal) =>
        DrawAlpha(bytes, Mask, Width, Height, (g, rect) =>
        {
            // Firmware reserves the left 1/3 for the radio label and arrows.
            // Center bare standby bars when neither layer is present.
            if (!signal.ShowOnTaskbar && string.IsNullOrEmpty(signal.Radio)) rect.X -= 9;
            SignalArtwork.Draw(g, rect, Color.White, signal.Bars, signal.Radio, signal.ShowOnTaskbar, signal.Activity);
        });

    private static void DrawAlpha(byte[] dest, int offset, int width, int height, Action<Graphics, Rectangle> paint)
    {
        using var image = new Bitmap(width, height, PixelFormat.Format32bppArgb);
        var rect = new Rectangle(0, 0, width, height);
        using (var g = Graphics.FromImage(image))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            paint(g, rect);
        }
        var pixels = image.LockBits(rect, ImageLockMode.ReadOnly, image.PixelFormat);
        try
        {
            for (int y = 0; y < height; ++y)
                for (int x = 0; x < width; ++x)
                    dest[offset + y * width + x] = Marshal.ReadByte(pixels.Scan0, pixels.Stride * y + 4 * x + 3);
        }
        finally { image.UnlockBits(pixels); }
    }
}
