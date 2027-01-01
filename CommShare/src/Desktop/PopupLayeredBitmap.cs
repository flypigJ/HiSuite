using System.Runtime.InteropServices;

namespace CommShare.Desktop;

// Commit the entire bitmap and the window's physical bounds together.
internal static class LayeredBitmap
{
    internal static bool Present(nint hwnd, Bitmap surface, Point? destination)
    {
        nint dc = CreateCompatibleDC(0);
        if (dc == 0) return false;
        nint bitmap = 0, previous = 0;
        try
        {
            bitmap = surface.GetHbitmap(Color.FromArgb(0));
            previous = SelectObject(dc, bitmap);
            if (previous == 0) return false;
            var size = surface.Size;
            var source = Point.Empty;
            var blend = new BlendFunction { Alpha = 255, Format = 1 }; // AC_SRC_ALPHA
            // A child that follows its parent can update its pixels without
            // supplying a new screen position.
            return destination is Point dst
                ? UpdateLayeredWindow(hwnd, 0, ref dst, ref size, dc, ref source, 0, ref blend, 2)
                : UpdateLayeredWindow(hwnd, 0, 0, ref size, dc, ref source, 0, ref blend, 2); // ULW_ALPHA
        }
        finally
        {
            if (previous != 0) SelectObject(dc, previous);
            if (bitmap != 0) DeleteObject(bitmap);
            DeleteDC(dc);
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)] private struct BlendFunction { public byte Op, Flags, Alpha, Format; }

    [DllImport("user32.dll")] private static extern bool UpdateLayeredWindow(nint hwnd, nint hdcDst, ref Point pptDst,
        ref Size psize, nint hdcSrc, ref Point pptSrc, uint crKey, ref BlendFunction pblend, uint dwFlags);
    [DllImport("user32.dll")] private static extern bool UpdateLayeredWindow(nint hwnd, nint hdcDst, nint pptDst,
        ref Size psize, nint hdcSrc, ref Point pptSrc, uint crKey, ref BlendFunction pblend, uint dwFlags);
    [DllImport("gdi32.dll")] private static extern nint CreateCompatibleDC(nint hdc);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(nint hdc);
    [DllImport("gdi32.dll")] private static extern nint SelectObject(nint hdc, nint obj);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(nint obj);
}
