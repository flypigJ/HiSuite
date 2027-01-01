using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media.Imaging;

namespace HiSuite;

internal sealed class SetupLauncher
{
    static readonly Assembly Binary = typeof(SetupLauncher).Assembly;
    static readonly string Executable = Binary.Location;
    static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    static readonly string Target = Path.Combine(ProgramFiles, "HiSuiteLocal");
    static readonly bool InPlace = String.Equals(Executable, Path.Combine(Target, "Uninstall.exe"), StringComparison.OrdinalIgnoreCase);
    static readonly string DisplayVersion = Binary.GetName().Version.ToString(2);
    const string Gate = @"Global\HiSuite.Local.Setup";
    readonly Window window;
    readonly bool remove, repair;
    readonly string action;
    enum Page { Ready, Runtime, Extracting, Running, Failed, Done }
    Page page;
    CancellationTokenSource cancel;
    string error;
    int warnings;
    int exitCode = 1602;

    [STAThread]
    static int Main(string[] args)
    {
        try
        {
            var app = new Application();
            var ui = new SetupLauncher(InPlace || args.Contains("--uninstall"), args.SequenceEqual(new[] { "--preview" }));
            app.Run(ui.window);
            if (InPlace && ui.exitCode == 0) CleanupLauncher();
            return ui.exitCode;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.GetBaseException().Message, "HiSuite 启动失败", MessageBoxButton.OK, MessageBoxImage.Error);
            return 1;
        }
    }

    static BitmapImage Icon(string name)
    {
        using var data = Binary.GetManifestResourceStream(name);
        var image = new BitmapImage();
        image.BeginInit();
        image.CacheOption = BitmapCacheOption.OnLoad;
        image.StreamSource = data;
        image.EndInit();
        image.Freeze();
        return image;
    }

    T Find<T>(string name) where T : FrameworkElement { return (T)window.FindName(name); }
    TextBlock Label(string name) { return Find<TextBlock>(name); }
    CheckBox Check(string name) { return Find<CheckBox>(name); }
    Button Primary { get { return Find<Button>("Primary"); } }
    Button Secondary { get { return Find<Button>("Secondary"); } }
    TextBox Log { get { return Find<TextBox>("Log"); } }
    void Show(string name, bool visible) { Find<FrameworkElement>(name).Visibility = visible ? Visibility.Visible : Visibility.Collapsed; }


    internal SetupLauncher(bool uninstall, bool preview)
    {
        remove = uninstall;
        repair = !preview && File.Exists(Path.Combine(Target, "install-info.json"));
        action = remove ? "卸载" : repair ? "更新或修复" : "安装";
        using var markup = Binary.GetManifestResourceStream("SetupView.xaml");
        window = (Window)XamlReader.Load(markup);
        window.Title = $"HiSuite {DisplayVersion} · {action}程序";
        window.MaxHeight = Math.Max(300, SystemParameters.WorkArea.Height - 36);
        window.Icon = Find<Image>("SuiteIcon").Source = Icon("MultiDevice.png");
        Find<Image>("ShareIcon").Source = Icon("ShareLogo.png");
        Find<Image>("CommIcon").Source = Icon("communicationshare.png");
        Label("Location").Text = Target;
        Label("Location").ToolTip = Target;
        if (remove)
            Label("Notice").Text = "如已开启登录启动或文件右键分享，请先在应用中关闭，再从系统托盘退出两个应用。个人配置和接收的文件将保留。";
        else if (!preview)
            Label("Space").Text = $"约 {Package.InstalledMiB(Executable)} MiB";
        Find<Button>("CopyDetails").Click += delegate { CopyLog(); };
        Primary.Click += delegate
        {
            if (preview || page == Page.Done) window.Close();
            else if (page == Page.Failed) Ready();
            else if (page == Page.Ready && !remove && !DesktopRuntime.Installed) AskForRuntime();
            else if (page == Page.Ready || page == Page.Runtime) Start();
        };
        Secondary.Click += delegate
        {
            if (page == Page.Runtime) Ready();
            else window.Close();
        };
        window.Closing += (sender, e) =>
        {
            if (page == Page.Extracting) { e.Cancel = true; cancel.Cancel(); }
            if (page == Page.Running) { e.Cancel = true; Label("Hint").Text = "操作进行中，请稍候"; }
        };
        window.PreviewKeyDown += (sender, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            if (page == Page.Runtime) Ready();
            else window.Close();
        };
        Ready();
    }

    void AskForRuntime()
    {
        page = Page.Runtime;
        Show("Ready", false);
        Show("Space", false);
        Show("Activity", true);
        Show("Progress", false);
        Label("Heading").Text = "安装 .NET 10 桌面运行时";
        Label("Step").Text = "华为分享和通信共享需要此运行时。";
        Label("Percent").Text = "";
        Label("Message").Text = $"将从微软官方下载 .NET 桌面运行时 {DesktopRuntime.Version} (x64)。校验通过后，请在微软安装向导中完成安装。";
        Primary.Content = "下载并安装";
        Secondary.Content = "取消";
    }

    void Ready()
    {
        page = Page.Ready;
        ShowFailureDetails(false);
        Show("Ready", true);
        Show("Introduction", !remove);
        Show("Options", !remove);
        Show("Space", !remove);
        Show("Notice", remove || repair);
        Show("Activity", false);
        Show("Primary", true);
        Show("Secondary", true);
        Label("Heading").Text = $"{action} HiSuite {DisplayVersion}";
        Primary.Content = remove ? "确认卸载" : action;

        Secondary.Content = "取消";
        Label("Hint").Text = "";
    }

    async void Start()
    {
        try
        {
            bool shortcuts = Check("Shortcuts").IsChecked == true;
            bool runtime = page == Page.Runtime;
            using (cancel = new CancellationTokenSource())
            {
                Begin();
                if (runtime)
                {
                    Label("Heading").Text = "安装 .NET 10 桌面运行时";
                    Label("Step").Text = "正在下载并校验运行时";
                    Label("Message").Text = "下载完成后会打开微软安装向导。";
                    Find<ProgressBar>("Progress").IsIndeterminate = true;
                    await Task.Run(() => DesktopRuntime.InstallAsync(() => window.Dispatcher.Invoke(() =>
                    {
                        cancel.Token.ThrowIfCancellationRequested();
                        SetBusy(false);
                        Label("Step").Text = "请完成微软安装向导";
                        Label("Message").Text = "安装完成后，HiSuite 将自动继续。";
                    }), cancel.Token));
                    Begin();
                }
                await Task.Run(() => Run(shortcuts, cancel.Token));
            }
            Finish(true);
        }
        catch (OperationCanceledException) { Ready(); }
        catch (Exception ex)
        {
            Append(ex.Message);
            error = error ?? ex.Message;
            Finish(false);
        }
    }

    void Begin()
    {
        warnings = 0;
        error = null;
        Log.Text = "";
        Show("Ready", false);
        Show("Space", false);
        Show("Activity", true);
        Show("Progress", true);
        Show("Primary", false);
        Label("Heading").Text = "正在" + action + " HiSuite";
        Label("Message").Text = "请保持此窗口打开。完成后会显示操作结果。";
        Find<ProgressBar>("Progress").IsIndeterminate = false;
        ShowStep(0, "正在准备文件");
        SetBusy(!remove);
    }

    void SetBusy(bool extracting)
    {
        page = extracting ? Page.Extracting : Page.Running;
        Show("Secondary", extracting);
        Label("Hint").Text = extracting ? "可随时取消" : "正在" + action + "，请勿关闭计算机";
    }

    void Run(bool shortcuts, CancellationToken token)
    {
        using var mutex = new Mutex(false, Gate);
        try { if (!mutex.WaitOne(0)) throw new InvalidOperationException("已有安装或卸载任务正在运行，请在完成后再试。"); }
        catch (AbandonedMutexException) { }
        string work = null;
        try
        {
            if (remove)
            {
                if (!File.Exists(Path.Combine(Target, "install-info.json")))
                    throw new IOException("未找到此版本的安装记录。");
                foreach (string path in new[] { Target, Path.Combine(Target, "Uninstall.ps1"), Path.Combine(Target, "InstallCommon.ps1") })
                    if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                        throw new IOException("卸载目录和脚本不能是链接。");
                Execute(Path.Combine(Target, "Uninstall.ps1"), InPlace ? "-KeepLauncher" : null);
                return;
            }

            // Elevated scripts stay in a fresh, administrator-controlled staging directory.
            work = Path.Combine(ProgramFiles, "HiSuiteLocal-Setup-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(work);
            Package.Unpack(Executable, work, token, n => Post(() => ShowStep(n, "正在解压安装文件")));
            window.Dispatcher.Invoke(() => SetBusy(false));
            token.ThrowIfCancellationRequested();
            Execute(Path.Combine(work, "Install.ps1"), shortcuts ? null : "-SkipShortcuts");
        }
        finally
        {
            mutex.ReleaseMutex();
            if (work != null && Directory.Exists(work))
            {
                try { Directory.Delete(work, true); }
                catch (Exception ex) { Post(() => Receive("WARNING: 无法清理临时文件 " + ex.Message)); }
            }
        }
    }

    static readonly string PowerShell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

    // Windows locks the running EXE. Only remove this exact file after the process
    // exits, and skip cleanup if another installer already re-created the marker.
    static void CleanupLauncher()
    {
        const string cleanup = """
            $ErrorActionPreference = 'Stop'
            $dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HiSuiteLocal'
            $exe = Join-Path $dir 'Uninstall.exe'
            $gate = [Threading.Mutex]::new($false, 'Global\HiSuite.Local.Setup')
            if (!$gate.WaitOne(0)) { exit }
            try {
                for ($i = 0; $i -lt 50; $i++) {
                    Start-Sleep -Milliseconds 200
                    if (Test-Path -LiteralPath (Join-Path $dir 'install-info.json')) { exit }
                    if (([IO.File]::GetAttributes($dir) -bor [IO.File]::GetAttributes($exe)) -band [IO.FileAttributes]::ReparsePoint) { exit }
                    try { [IO.File]::Delete($exe); break } catch {}
                }
                try { [IO.Directory]::Delete($dir) } catch {}
            } finally { $gate.ReleaseMutex(); $gate.Dispose() }
            """;
        var start = new ProcessStartInfo(PowerShell)
        {
            CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory
        };
        start.Arguments = "-NoProfile -NonInteractive -Command \"" + cleanup + "\"";
        using (Process.Start(start)) { }
    }

    void Execute(string file, string option)
    {
        var start = new ProcessStartInfo(PowerShell)
        {
            WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        start.Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{file}\" -InstallDir \"{Target}\" {option}";
        void Read(object sender, DataReceivedEventArgs e)
        {
            if (e.Data != null) Post(() => Receive(e.Data));
        }
        using var child = new Process { StartInfo = start };
        child.OutputDataReceived += Read;
        child.ErrorDataReceived += Read;
        child.Start();
        child.BeginOutputReadLine();
        child.BeginErrorReadLine();
        child.WaitForExit();
        if (child.ExitCode != 0) throw new InvalidOperationException("操作未完成，退出码 " + child.ExitCode + "。请检查详细日志。");
    }

    void Post(Action update) => window.Dispatcher.BeginInvoke(update);

    void Append(string line)
    {
        Log.AppendText(line + Environment.NewLine);
        Log.ScrollToEnd();
    }

    internal void Receive(string line)
    {
        if (line.StartsWith("@@step "))
        {
            var fields = line.Split(new[] { ' ' }, 3);
            int n;
            if (fields.Length == 3 && Int32.TryParse(fields[1], out n)) ShowStep(n, fields[2]);
            return;
        }
        if (line.Contains("WARNING:")) warnings++;
        int mark = line.IndexOf("ERROR:", StringComparison.Ordinal);
        if (mark >= 0) error = line.Substring(mark + 6).Trim();
        Append(line);
    }

    void ShowStep(int value, string text)
    {
        Label("Step").Text = text;
        Label("Percent").Text = value + "%";
        Find<ProgressBar>("Progress").Value = value;
    }

    void ShowFailureDetails(bool visible)
    {
        Show("Details", visible);
        Find<Expander>("Details").IsExpanded = visible;
        Show("CopyDetails", visible);
    }

    void Finish(bool success)
    {
        exitCode = success ? 0 : 1;
        page = success ? Page.Done : Page.Failed;
        Show("Ready", false);
        Show("Activity", true);
        Show("Primary", true);
        Show("Secondary", !success);
        Show("Progress", success);
        ShowFailureDetails(!success || warnings > 0);
        Label("Heading").Text = action + (success ? "完成" : "未完成");
        Label("Hint").Text = "";

        Primary.Content = success ? "完成" : "返回重试";
        Secondary.Content = "关闭";
        if (!success)
        {
            Label("Step").Text = "请检查以下信息后重试";
            Label("Percent").Text = "";
            Label("Message").Text = error;
            return;
        }
        ShowStep(100, warnings > 0 ? "有 " + warnings + " 条提示，请检查详细日志" : remove ? "已移除应用" : "华为分享和通信共享已就绪");
        Label("Message").Text = remove ? "已移除 HiSuite，保留个人配置。"
            : Check("Shortcuts").IsChecked == true ? "从开始菜单的 HiSuite Local 文件夹打开应用。"
            : "请从 " + Target + " 打开应用。";
    }

    void CopyLog()
    {
        try
        {
            Clipboard.SetText(Log.Text);
            Label("Hint").Text = "已复制日志";
        }
        catch { Label("Hint").Text = "请展开日志手动复制"; }
    }
}
