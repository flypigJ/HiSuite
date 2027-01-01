using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Windowing;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;

namespace HiSuite;

public sealed partial class App : Application
{
    public App() { InitializeComponent(); }
    internal static Action Launch;
    protected override void OnLaunched(LaunchActivatedEventArgs args) => Launch();
}

public sealed partial class SetupView : UserControl
{
    public SetupView() { InitializeComponent(); }
}

internal sealed class SetupLauncher
{
    static readonly Assembly Binary = typeof(SetupLauncher).Assembly;
    static readonly string Executable = Environment.ProcessPath;
    static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    static readonly string Target = Path.Combine(ProgramFiles, "HiSuiteLocal");
    static readonly bool InPlace = String.Equals(Executable, Path.Combine(Target, "Uninstall.exe"), StringComparison.OrdinalIgnoreCase);
    static readonly string DisplayVersion = Binary.GetName().Version.ToString(2);
    const string Gate = @"Global\HiSuite.Local.Setup";
    readonly Window window;
    readonly SetupView view;
    readonly Microsoft.UI.Dispatching.DispatcherQueue queue;
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr owner, string text, string title, uint type);
    [DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hwnd);
    readonly bool remove;
    readonly string action;
    readonly bool repair;
    enum Page { Ready, Extracting, Running, Failed, Done }
    Page page;
    CancellationTokenSource cancel;
    string error;
    int warnings;
    int exitCode = 1602;

    [STAThread]
    static int Main(string[] args)
    {
        if (args is ["--check-package", var file])
        {
            try
            {
                string work = Directory.CreateTempSubdirectory("HiSuite-Check-").FullName;
                try { Unpack(file, work, CancellationToken.None, _ => { }); }
                finally { Directory.Delete(work, true); }
                Console.WriteLine("HiSuite " + DisplayVersion + " package verified.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.GetBaseException().Message);
                return 1;
            }
        }

        try
        {
            bool uninstall = InPlace || args.Contains("--uninstall");
            SetupLauncher ui = null;
            WinRT.ComWrappersSupport.InitializeComWrappers();
            App.Launch = () =>
            {
                try
                {
                    ui = new SetupLauncher(uninstall, args is ["--preview"]);
                    ui.window.Activate();
                }
                catch (Exception error)
                {
                    MessageBoxW(IntPtr.Zero, error.GetBaseException().Message, "HiSuite 启动失败", 16);
                    Application.Current.Exit();
                }
            };
            XamlGeneratedProgram.XamlGeneratedMain();
            if (ui == null) return 1;
            if (InPlace && ui.exitCode == 0) CleanupLauncher();
            return ui.exitCode;
        }
        catch (Exception ex)
        {
            MessageBoxW(IntPtr.Zero, ex.GetBaseException().Message, "HiSuite 启动失败", 16);
            return 1;
        }
    }

    T Find<T>(string name) where T : FrameworkElement { return (T)view.FindName(name); }
    TextBlock Label(string name) { return Find<TextBlock>(name); }
    CheckBox Check(string name) { return Find<CheckBox>(name); }
    Button Primary { get { return Find<Button>("Primary"); } }
    Button Secondary { get { return Find<Button>("Secondary"); } }
    TextBox Log { get { return Find<TextBox>("Log"); } }
    void Show(string name, bool visible) { Find<FrameworkElement>(name).Visibility = visible ? Visibility.Visible : Visibility.Collapsed; }

    static (int Size, string Digest) PackageInfo()
    {
        using var stream = Binary.GetManifestResourceStream("size.txt")
            ?? throw new InvalidDataException("缺少安装包信息。");
        using var reader = new StreamReader(stream);
        string size = reader.ReadLine();
        string hash = reader.ReadLine();
        if (!int.TryParse(size, out int mb) || mb < 1 || hash?.Length != 64)
            throw new InvalidDataException("安装包信息无效。");
        return (mb, hash);
    }

    internal SetupLauncher(bool uninstall, bool preview)
    {
        remove = uninstall;
        repair = !preview && File.Exists(Path.Combine(Target, "install-info.json"));
        action = remove ? "卸载" : repair ? "更新或修复" : "安装";
        view = new SetupView();
        window = new Window { Content = view, Title = $"HiSuite {DisplayVersion} · {action}程序" };
        queue = window.DispatcherQueue;
        window.AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "MultiDevice.ico"));
        if (window.AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
        }
        Label("Location").Text = Target;
        ToolTipService.SetToolTip(Label("Location"), Target);
        if (remove)
            Label("Notice").Text = "如已开启登录启动或文件右键分享，请先在应用中关闭，再从系统托盘退出两个应用。个人配置和接收的文件将保留。";
        Find<Button>("CopyDetails").Click += delegate { CopyLog(); };
        if (!remove)
        {
            int apps = PackageInfo().Size;
            if (preview) Label("Space").Text = $"应用约 {apps} MB";
            else
            {
                using var bundle = File.OpenRead(Executable);
                long stub = bundle.Length - PayloadSize(bundle) - 16;
                Label("Space").Text = $"约 {apps + Math.Ceiling(stub / 1048576d)} MB";
            }
        }
        Primary.Click += delegate
        {
            if (preview || page == Page.Done) window.Close();
            else if (page == Page.Failed) Ready();
            else if (page == Page.Ready) Start();
        };
        Secondary.Click += delegate
        {
            if (page == Page.Extracting) cancel.Cancel();
            else if (page != Page.Running) window.Close();
        };
        window.AppWindow.Closing += (sender, e) =>
        {
            if (page == Page.Extracting) { e.Cancel = true; cancel.Cancel(); }
            if (page == Page.Running) { e.Cancel = true; Label("Hint").Text = "操作进行中，请稍候"; }
        };
        view.PreviewKeyDown += (sender, e) =>
        {
            if (e.Key != Windows.System.VirtualKey.Escape) return;
            if (page == Page.Extracting) cancel.Cancel();
            else if (page != Page.Running) window.Close();
        };
        Ready(initial: true);
    }

    void FitWindow(bool initial = false)
    {
        var app = window.AppWindow;
        var area = DisplayArea.GetFromWindowId(app.Id, DisplayAreaFallback.Primary).WorkArea;
        int centerY = initial ? area.Y + area.Height / 2 : app.Position.Y + app.Size.Height / 2;
        double scale = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(window)) / 96d;
        view.Measure(new Windows.Foundation.Size(500, double.PositiveInfinity));
        app.ResizeClient(new SizeInt32((int)Math.Round(500 * scale),
            Math.Min(area.Height - 56, (int)Math.Ceiling(view.DesiredSize.Height * scale))));
        var size = app.Size;
        int x = initial ? area.X + (area.Width - size.Width) / 2 : app.Position.X;
        int y = Math.Clamp(centerY - size.Height / 2, area.Y, area.Y + Math.Max(0, area.Height - size.Height));
        app.Move(new PointInt32(x, y));
    }

    void Ready(bool initial = false)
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
        FitWindow(initial);
    }

    async void Start()
    {
        try
        {
            bool shortcuts = Check("Shortcuts").IsChecked == true;
            Begin();
            using (cancel = new CancellationTokenSource())
                await Task.Run(() => Run(shortcuts, cancel.Token));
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
        ShowStep(0, "正在准备文件");
        SetBusy(!remove);
        FitWindow();
    }

    void SetBusy(bool extracting)
    {
        page = extracting ? Page.Extracting : Page.Running;
        Show("Secondary", extracting);
        Label("Hint").Text = extracting ? "解压期间可取消" : "正在" + action + "，请勿关闭计算机";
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
            Unpack(Executable, work, token, n => Post(() => ShowStep(n, "正在解压安装文件")));
            var transition = new TaskCompletionSource();
            Post(() => { SetBusy(false); transition.SetResult(); });
            transition.Task.GetAwaiter().GetResult();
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

    // The standalone file is the WinUI bundle, a ZIP, its Int64 length and the "HiSuite1" marker.
    // Preserve just the bundle prefix for the installed uninstaller.
    static long PayloadSize(Stream bundle)
    {
        if (bundle.Length < 16) throw new InvalidDataException("安装包不完整。");
        bundle.Seek(-16, SeekOrigin.End);
        using var reader = new BinaryReader(bundle, Encoding.UTF8, leaveOpen: true);
        long size = reader.ReadInt64();
        if (size <= 0 || size >= bundle.Length - 16 || !reader.ReadBytes(8).AsSpan().SequenceEqual("HiSuite1"u8))
            throw new InvalidDataException("安装包格式无效，请重新下载。");
        return size;
    }

    static void Unpack(string file, string work, CancellationToken token, Action<int> report)
    {
        using var bundle = File.OpenRead(file);
        long size = PayloadSize(bundle);
        long offset = bundle.Length - 16 - size;
        using var map = MemoryMappedFile.CreateFromFile(bundle, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true);
        using var data = map.CreateViewStream(offset, size, MemoryMappedFileAccess.Read);
        if (Convert.ToHexString(SHA256.HashData(data)) != PackageInfo().Digest)
            throw new InvalidDataException("安装文件校验失败，请重新下载。");
        token.ThrowIfCancellationRequested();
        data.Position = 0;
        using var zip = new ZipArchive(data, ZipArchiveMode.Read);
        var required = new HashSet<string>(StringComparer.Ordinal)
        {
            "Install.ps1", "Uninstall.ps1", "InstallCommon.ps1", "LICENSE",
            "apps/CommShare-Local.exe", "apps/HuaweiShare.exe"
        };
        long total = offset + zip.Entries.Sum(e => e.Length);
        long done = 0;
        int last = -1;
        byte[] buffer = new byte[81920];
        void Copy(Stream input, string name, long length)
        {
            using var output = new FileStream(Path.Combine(work, name), FileMode.CreateNew, FileAccess.Write);
            int bytes;
            while ((bytes = input.Read(buffer)) > 0)
            {
                token.ThrowIfCancellationRequested();
                output.Write(buffer, 0, bytes);
                done += bytes;
                int percent = (int)(done * 35 / total);
                if (percent != last) report(last = percent);
            }
            if (output.Length != length) throw new InvalidDataException("安装文件不完整。");
        }

        using (var stub = map.CreateViewStream(0, offset, MemoryMappedFileAccess.Read))
            Copy(stub, "Setup.exe", offset);
        Directory.CreateDirectory(Path.Combine(work, "apps"));
        foreach (var entry in zip.Entries)
        {
            string name = entry.FullName.Replace('\\', '/');
            if (name == "apps/" && entry.Length == 0) continue;
            if (!required.Remove(name) || entry.Length == 0) throw new InvalidDataException("安装包中包含无效文件。");
            using var input = entry.Open();
            Copy(input, name, entry.Length);
        }
        if (required.Count > 0) throw new InvalidDataException("安装包中缺少文件。");
        foreach (string name in new[] { "Setup.exe", "apps/CommShare-Local.exe", "apps/HuaweiShare.exe" })
        {
            var info = FileVersionInfo.GetVersionInfo(Path.Combine(work, name));
            if (new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart) != Binary.GetName().Version)
                throw new InvalidDataException(name + " 与安装程序版本不一致。");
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
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-Command", cleanup })
            start.ArgumentList.Add(arg);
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
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file, "-InstallDir", Target })
            start.ArgumentList.Add(arg);
        if (option != null) start.ArgumentList.Add(option);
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

    void Post(Action update) { if (!queue.TryEnqueue(() => update())) throw new InvalidOperationException("安装窗口已关闭。"); }

    void Append(string line)
    {
        Log.Text += line + Environment.NewLine;
        Log.SelectionStart = Log.Text.Length;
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
            FitWindow();
            return;
        }
        ShowStep(100, warnings > 0 ? "有 " + warnings + " 条提示，请检查详细日志" : remove ? "已移除应用" : "华为分享和通信共享已就绪");
        Label("Message").Text = remove ? "已移除 HiSuite，保留个人配置。"
            : Check("Shortcuts").IsChecked == true ? "从开始菜单的 HiSuite Local 文件夹打开应用。"
            : "请从 " + Target + " 打开应用。";
        FitWindow();
    }

    void CopyLog()
    {
        try
        {
            var data = new DataPackage();
            data.SetText(Log.Text);
            Clipboard.SetContent(data);
            Clipboard.Flush();
            Label("Hint").Text = "已复制日志";
        }
        catch { Label("Hint").Text = "请展开日志手动复制"; }
    }
}
