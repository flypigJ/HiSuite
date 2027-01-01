using System.ComponentModel;

namespace CommShare.Desktop;

internal static class DesktopStartup
{
    // Called on the main STA before WinForms installs a synchronization
    // context. Only the approved instance may create windows or a tray icon.
    internal static int Run(SharingGrant grant, Action open)
    {
        try { grant.PrepareAsync().GetAwaiter().GetResult(); }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223) { return 0; }
        catch (Exception error) when (error is Win32Exception or IOException or InvalidDataException or
            UnauthorizedAccessException or OperationCanceledException or InvalidOperationException)
        {
            return 1;
        }
        if (!grant.Ready) return 1;
        open();
        return 0;
    }
}
