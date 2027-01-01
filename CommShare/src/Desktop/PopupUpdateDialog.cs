using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CommShare.Desktop;

internal static class UpdateDialog
{
    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern nint SendMessage(nint hwnd, uint message, nint wParam, nint lParam);

    internal static void Show(Version installed, Task<ReleaseUpdate?> check, Icon appIcon)
    {
        var download = new TaskDialogButton("查看发布页");
        var progress = CheckingPage(installed, check, download, appIcon);
        if (TaskDialog.ShowDialog(progress) != download || !check.IsCompletedSuccessfully ||
            check.Result is not { Available: true } result) return;
        try { Process.Start(new ProcessStartInfo(result.Page) { UseShellExecute = true })?.Dispose(); }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            MessageBox.Show("无法打开浏览器，请访问 " + result.Page, "HiSuite", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    internal static TaskDialogPage CheckingPage(Version installed, Task<ReleaseUpdate?> check, TaskDialogButton download,
        Icon appIcon)
    {
        string current = "当前版本 HiSuite v" + installed.ToString(installed.Revision > 0 ? 4 : installed.Build > 0 ? 3 : 2);
        var progress = new TaskDialogPage
        {
            Caption = "HiSuite",
            Heading = "正在检查更新…",
            Text = current,
            ProgressBar = new TaskDialogProgressBar { State = TaskDialogProgressBarState.Marquee },
            Buttons = { new TaskDialogButton("取消") },
            AllowCancel = true
        };
        progress.Created += async (_, _) =>
        {
            // An ownerless task dialog inherits the Windows host's generic caption icon.
            // The same HWND and tray-owned icon live across page navigation.
            const uint wmSetIcon = 0x80;
            SendMessage(progress.BoundDialog!.Handle, wmSetIcon, 0, appIcon.Handle);
            // Even a completed startup check must wait for the native dialog to be ready.
            await Task.Yield();
            var result = await check;
            if (progress.BoundDialog != null) progress.Navigate(ResultPage(current, result, download));
        };
        return progress;
    }

    internal static TaskDialogPage ResultPage(string current, ReleaseUpdate? result, TaskDialogButton download)
    {
        var page = new TaskDialogPage { Caption = "HiSuite", Text = current, AllowCancel = true };
        if (result is { Available: true })
        {
            page.Heading = $"发现新版本 HiSuite v{result.Version}";
            page.Text += Environment.NewLine + $"前往 GitHub 发布页下载并运行 {ReleaseUpdate.Installer}，一起更新通信共享和华为分享。";
            page.Buttons.Add(download);
            page.Buttons.Add(new TaskDialogButton("取消"));
        }
        else
        {
            page.Heading = result == null ? "暂时无法检查更新" : "已是最新版本";
            if (result == null) page.Text += Environment.NewLine + "请检查网络连接，稍后再试。";
            page.Buttons.Add(new TaskDialogButton("确定"));
        }
        return page;
    }
}
