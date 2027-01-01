namespace CommShare.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        // This instance performs only the approved preparation. It must not
        // activate the tray instance or subscribe to any desktop UI events.
        if (args is [SharingPreparation.Argument, ..]) return SharingPreparation.Run(args);
        if (args is ["--check-package"])
        {
            // Build but never dispatch the approval request in package checks.
            using var script = File.OpenRead(SharingPreparation.Script);
            var request = SharingPreparation.Request(Guid.NewGuid(), script);
            if (!request.UseShellExecute || request.Verb != "runas" ||
                !string.Equals(request.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return 1;
            ApplicationConfiguration.Initialize();
            using var icon = SignalArtwork.TrayIcon(SystemInformation.SmallIconSize);
            using var notice = NetworkNotifications.NotificationIcon(Color.White);
            using var checkGrant = new SharingGrant();
            using var panel = new SharingWindow(checkGrant, new WifiRadio().EnsureAsync);
            return icon.Handle != 0 && panel.Handle != 0 && notice.GetPixel(0, 0).A == 0 ? 0 : 1;
        }
        bool atLogin = args is [LoginConnection.Argument];
        if (!atLogin && args.Length != 0) return 2;
        if (atLogin && !LoginConnection.Enabled) return 0;
        using var activate = new EventWaitHandle(false, EventResetMode.AutoReset,
            @"Local\CommShareLocal.Desktop.Show", out bool created);
        if (!created)
        {
            if (!atLogin) activate.Set();
            return 0;
        }
        // Older builds only have the mutex and cannot receive a show request.
        using var instance = new Mutex(true, @"Local\CommShareLocal.Desktop", out bool first);
        if (!first) return 0;

        using var grant = new SharingGrant();
        return DesktopStartup.Run(grant, () =>
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new TrayApplication(atLogin, activate, grant));
        });
    }
}
