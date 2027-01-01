using System.Text;

namespace CleanShare.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        if (args.Length > 0 && args[0] == "--elevated-engine")
            return ReceiverEngineClient.RunWorkerMainAsync(args[1..]).GetAwaiter().GetResult();

        if (args.Length > 0 && args[0] is "--self-test" or "--check-package")
        {
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
            ApplicationConfiguration.Initialize();
            WindowsFormsSynchronizationContext.AutoInstall = false;
            int renderOption = Array.IndexOf(args, "--render-dir");
            string? renderDir = renderOption > 0 && renderOption + 1 < args.Length ? args[renderOption + 1] : null;
            if (args[0] == "--check-package") return DesktopSelfTest.CheckPackage(renderDir);
            return DesktopSelfTest.RunAsync(renderDir, checkExplorer: !args.Contains("--skip-explorer")).GetAwaiter().GetResult();
        }

        if (args is ["--verify-nearby-radio"])
            return DesktopSelfTest.RunLiveHardwareCheckAsync(includeElevated: false).GetAwaiter().GetResult();

        if (args.Length > 0 && args[0] == "--verify-live-hardware")
        {
            string? reportPath = args.Length >= 3 && args[1] == "--report" ? args[2] : null;
            return DesktopSelfTest.RunLiveHardwareCheckAsync(reportPath).GetAwaiter().GetResult();
        }

        if (args is ["--verify-live-send", var file, "--target", var device])
            return DesktopSelfTest.RunLiveSendWhileReceivingCheckAsync(file, device).GetAwaiter().GetResult();
        if (args is ["--verify-live-send", ..]) return 2;

        if (args is ["--verify-live-negotiate", "--target", var targetId])
            return DesktopSelfTest.RunLiveNegotiateWhileReceivingCheckAsync(targetId).GetAwaiter().GetResult();
        if (args is ["--verify-live-negotiate", ..]) return 2;

        var sharePaths = new List<string>();
        bool trayOnly = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] is "--share" or "--share-file")
            {
                for (int j = i + 1; j < args.Length && !args[j].StartsWith("--", StringComparison.Ordinal); j++)
                {
                    sharePaths.Add(args[j]);
                    i = j;
                }
            }
            else if (args[i] == "--tray")
            {
                trayOnly = true;
            }
            else if (File.Exists(args[i]) || Directory.Exists(args[i]))
            {
                sharePaths.Add(args[i]);
            }
            else return 2;
        }

        using var instance = new Mutex(true, @"Local\HuaweiShareLocal.Desktop.Instance", out bool first);
        if (!first)
        {
            var msg = sharePaths.Count > 0
                ? new DesktopCommandMessage("share", sharePaths.ToArray())
                : new DesktopCommandMessage("show", []);
            SingleInstanceBridge.TryForwardAsync(msg).GetAwaiter().GetResult();
            return 0;
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new ShareTrayContext(sharePaths.ToArray(), openSendWindowOnStart: !trayOnly));
        return 0;
    }
}
