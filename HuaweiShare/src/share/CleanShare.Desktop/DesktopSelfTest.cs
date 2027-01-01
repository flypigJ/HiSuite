using System.Drawing.Imaging;
using System.Text.Json;
using CleanShare.LiveProbe;
using HmsDiscovery;

namespace CleanShare.Desktop;

internal static class DesktopSelfTest
{
    internal static int CheckPackage(string? output)
    {
        try
        {
            foreach (string file in new[] { "HuaweiShare.exe", "HmsDiscovery.exe",
                "CleanShare.LiveProbe.exe", "CleanShare.dll", "shell-menu/CleanShareMenu.dll",
                "HuaweiShare.runtimeconfig.json", "HmsDiscovery.runtimeconfig.json", "CleanShare.LiveProbe.runtimeconfig.json" })
                if (!File.Exists(Path.Combine(AppContext.BaseDirectory, file))) throw new FileNotFoundException(file);
            if (File.Exists(Path.Combine(AppContext.BaseDirectory, "coreclr.dll")) ||
                File.Exists(Path.Combine(AppContext.BaseDirectory, "Microsoft.UI.Xaml.dll")))
                throw new InvalidDataException("Unexpected bundled .NET or WinUI runtime.");
            if (!File.Exists(DesktopEntry.Path)) throw new FileNotFoundException("Launcher");
            using var icon = ShareIcons.Launcher(32);
            CheckOffscreenHarmonyUiRenders(output);
            Console.WriteLine("[PASS] Package components and desktop surfaces");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }

    public static async Task<int> RunAsync(string? renderOutputDir, bool checkExplorer)
    {
        Console.WriteLine("=== HuaweiShare Desktop 自动化自检 ===");
        string tempDir = Path.Combine(Path.GetTempPath(), "huaweishare-desktop-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            CheckSettingsRoundTrip(tempDir);
            if (checkExplorer) CheckIsolatedExplorerMenuRoundTrip();
            else Console.WriteLine("[SKIP] Explorer integration requires HKCU test key access.");
            // Run WinForms off-screen UI renders on the [STAThread] main thread before any async await switches to ThreadPool.
            CheckOffscreenHarmonyUiRenders(renderOutputDir);
            await CheckNearbyAccountAsync();
            CheckLocalHistory(tempDir);
            await CheckSingleInstancePipeAsync();
            await CheckCrossProcessEnginePipeAsync(tempDir);
            Console.WriteLine("[PASS] HuaweiShare Desktop 所选检查通过");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] DesktopSelfTest: {ex}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static void CheckSettingsRoundTrip(string tempDir)
    {
        string path = Path.Combine(tempDir, "settings.json");
        var s = new ShareSettings
        {
            DisplayName = "MyHuaweiPC-测试超长名字裁剪",
            ReceiveDirectory = Path.Combine(tempDir, "inbox"),
            ReceivingEnabled = true,
            AutoAcceptTrustedSameAccount = true,
            PreserveSubdirectories = true
        };
        s.Save(path);
        var loaded = ShareSettings.Load(path);
        if (System.Text.Encoding.UTF8.GetByteCount(loaded.DisplayName) > 15 ||
            !loaded.AutoAcceptTrustedSameAccount ||
            loaded.ReceiveDirectory != s.ReceiveDirectory)
            throw new InvalidDataException("ShareSettings 往返校验失败。");
        Console.WriteLine($"[PASS] ShareSettings 读写与 UTF-8 广播名裁剪 ({loaded.DisplayName})");
    }

    private static async Task CheckSingleInstancePipeAsync()
    {
        string pipe = "HuaweiShare.SelfTest.Cmd." + Guid.NewGuid().ToString("N");
        var received = new TaskCompletionSource<DesktopCommandMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var bridge = new SingleInstanceBridge(pipe);
        bridge.StartListening(msg => received.TrySetResult(msg));
        await Task.Delay(80);
        string[] samplePaths = [@"C:\测试目录\文件一.txt", @"C:\测试目录\子文件夹", @"C:\测试目录\带 空格 & 符号.pdf"];
        bool ok = await SingleInstanceBridge.TryForwardAsync(new DesktopCommandMessage("share", samplePaths), pipe);
        if (!ok) throw new IOException("单实例管道发送失败。");
        var got = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (got.Action != "share" || !got.Paths.SequenceEqual(samplePaths))
            throw new InvalidDataException("单实例多路径合并转发内容不匹配。");
        Console.WriteLine("[PASS] SingleInstanceBridge 多文件/中文路径管道合并转发");
    }

    private static async Task CheckCrossProcessEnginePipeAsync(string tempDir)
    {
        string exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "HuaweiShare.exe");
        var settings = new ShareSettings { DisplayName = "Loop-PC", ReceiveDirectory = tempDir, AutoAcceptTrustedSameAccount = true };
        var stateReady = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var progressList = new List<int>();
        var completed = new TaskCompletionSource<CompletedBatchResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var client = new ReceiverEngineClient(settings, new ReceiverCallbacks
        {
            OnStateChanged = (st, msg) => { if (st == "ready") stateReady.TrySetResult(msg); },
            OnIncomingApprovalAsync = (req, _) => Task.FromResult(!req.IsTrustedSameAccount && req.SessionId == "LOOP-01"),
            OnProgress = p => { lock (progressList) progressList.Add(p.Percent); },
            OnCompleted = c => completed.TrySetResult(c),
        });

        await client.StartElevatedWorkerAsync(exe, loopbackNoRunAs: true);
        string readyMsg = await stateReady.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var result = await completed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await client.StopAsync();

        if (!readyMsg.Contains("Loop-PC") || result.AutoAccepted || !progressList.Contains(50) || !progressList.Contains(100))
            throw new InvalidDataException("跨进程引擎管道回环事件不完整。");
        Console.WriteLine("[PASS] ReceiverEngineClient 跨进程审批、未核验身份降级、接收进度和退出回收");
    }

    private static void CheckIsolatedExplorerMenuRoundTrip()
    {
        string exe = DesktopEntry.Path;
        string verId = Guid.NewGuid().ToString("N");
        try
        {
            ExplorerIntegration.InstallClassicAndSendTo(exe, verId);
            var st1 = ExplorerIntegration.Inspect(exe, verId);
            if (!st1.FileContextInstalled || !st1.DirectoryContextInstalled)
                throw new InvalidDataException("隔离右键菜单注册未生效。");
            ExplorerIntegration.RemoveClassicAndSendTo(exe, verId);
            var st2 = ExplorerIntegration.Inspect(exe, verId);
            if (st2.FileContextInstalled || st2.DirectoryContextInstalled)
                throw new InvalidDataException("隔离右键菜单移除未清理干净。");
            Console.WriteLine("[PASS] ExplorerIntegration 隔离注册表安装/检查/卸载往返");
        }
        finally
        {
            ExplorerIntegration.RemoveClassicAndSendTo(exe, verId);
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree($@"Software\CleanShareLocal\Verification\{verId}", false);
        }
    }

    private static async Task CheckNearbyAccountAsync()
    {
        static void Require(bool success, string what)
        {
            if (!success) throw new InvalidDataException(what);
        }

        var verified = new AccountTrustSnapshot(AccountTrustLevel.VerifiedAndLinked, "test", true, "已关联");
        var unavailable = new AccountTrustSnapshot(AccountTrustLevel.Unavailable, "", true, "服务未就绪");
        var result = unavailable;
        var hold = new TaskCompletionSource<AccountTrustSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        bool delay = false;
        using var monitor = new NearbyAccountMonitor(() => null, (_, _) =>
        {
            calls++;
            if (!delay) return Task.FromResult(result);
            waiting.TrySetResult();
            return hold.Task;
        });
        await monitor.RefreshAsync();
        Require(!monitor.CanAccept(true, true), "logged-out user must confirm manually");
        result = verified;
        await monitor.RefreshAsync();
        Require(monitor.CanAccept(true, true) && !monitor.CanAccept(true, false) && !monitor.CanAccept(false, true),
            "both offer verification and user consent required");
        delay = true;
        var pending = monitor.RefreshAsync();
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Require(ReferenceEquals(pending, monitor.RefreshAsync()) && calls == 3, "duplicate proximity events");
        monitor.SetSession(isLocked: true);
        hold.SetResult(verified);
        await pending;
        Require(!monitor.CanAccept(true, true), "late login after session lock");
        monitor.SetSession(isSuspended: true);
        monitor.SetSession(isLocked: false);
        await monitor.RefreshAsync();
        Require(!monitor.Ready && calls == 3, "unlock during sleep");
        delay = false;
        monitor.SetSession(isSuspended: false);
        await monitor.RefreshAsync();
        Require(monitor.CanAccept(true, true), "successful verification after resume");
        monitor.Reset();
        Require(!monitor.CanAccept(true, true), "forget link");
        int oldGeneration = monitor.Generation;
        monitor.ReceiverChanging();
        Require(!monitor.CanReceive(oldGeneration, true, false) && !monitor.CanReceive(monitor.Generation, true, true) &&
            !monitor.CanReceive(monitor.Generation, false, false), "stale, paused or disabled receiver");
        var paired = new DiscoveredDeviceView("phone", "手机", true, true, 3, true, true);
        var other = new DiscoveredDeviceView("other", "手机", true, true, 8);
        Require(ShareSendForm.SelectOnDiscovery(null, [other, paired]) == paired.Id &&
            ShareSendForm.SelectOnDiscovery(other.Id, [other, paired]) == other.Id &&
            ShareSendForm.SelectOnDiscovery(other.Id, [paired]) == null &&
            ShareSendForm.SelectOnDiscovery(null, [other]) == null &&
            ShareSendForm.SelectOnDiscovery(null, [paired, paired with { Id = "copy" }]) == null,
            "never substitute a recipient or select a mere candidate");
        Console.WriteLine("[PASS] 同账号启动、靠近合并、锁屏失效、唤醒重查、来件单独核验、目标选择");
    }

    private static void CheckLocalHistory(string tempDir)
    {
        var path = Path.Combine(tempDir, "history.bin");
        var history = new TransferHistory(path);
        history.Add(new(DateTimeOffset.UtcNow, "example.txt", "Example", true, TransferResult.Completed), required: true);
        if (new TransferHistory(path).Visible() is not [{ Name: "example.txt" }]) throw new IOException("Missing history");
        history.Clear();
        if (new TransferHistory(path).Visible().Length != 0) throw new IOException("History was not cleared");
    }

    private static void CheckOffscreenHarmonyUiRenders(string? outDir)
    {
        if (!string.IsNullOrWhiteSpace(outDir)) Directory.CreateDirectory(outDir);

        void RenderForm(Form form, string fileName)
        {
            form.StartPosition = FormStartPosition.Manual;
            form.ShowInTaskbar = false;
            form.Location = new Point(-16000, -16000);
            form.Show();
            form.PerformLayout();
            Application.DoEvents();
            using var bmp = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bmp, new Rectangle(0, 0, form.Width, form.Height));
            form.Hide();
            if (bmp.Width < 220 || bmp.Height < 100)
                throw new InvalidDataException($"离屏渲染尺寸异常: {fileName}");
            if (!string.IsNullOrWhiteSpace(outDir))
            {
                string target = Path.Combine(outDir, fileName);
                bmp.Save(target, ImageFormat.Png);
                Console.WriteLine($"  [UI Render] {target} ({bmp.Width}x{bmp.Height})");
            }
        }

        using var menu = new TrayMenu();
        var settings = new ShareSettings { DisplayName = "HuaweiShare-PC", ReceiveDirectory = @"D:\Downloads\HuaweiShareLocal", AutoAcceptTrustedSameAccount = true };
        var samples = Directory.CreateTempSubdirectory("share-sample-");
        string[] files = [Path.Combine(samples.FullName, "项目计划.pdf"), Path.Combine(samples.FullName, "产品设计稿.png")];
        try
        {
            File.WriteAllBytes(files[0], new byte[120250]);
            File.WriteAllBytes(files[1], new byte[1456378]);
            var sampleDevices = new List<DiscoveredDeviceView>
            {
                new("1122334455667788", "Pura 80 Pro", IsSameAccount: true, CanConnect: true, Reports: 28, CanAssociate: true, IsLinked: true),
                new("AABBCCDDEEFF0011", "MatePad Pro", IsSameAccount: false, CanConnect: true, Reports: 14),
            };
            var trust = new AccountTrustSnapshot(AccountTrustLevel.VerifiedAndLinked, "6.9.0.300", true, "同账号已关联 · HMS SDK 6.9.0.300");

            using (var sendLight = new ShareSendForm(settings, () => Task.CompletedTask, () => Task.CompletedTask, _ => { }, () => true, PopupTheme.Light, preview: true))
            {
                sendLight.PopulateSampleForRenderTest(files, sampleDevices, trust);
                RenderForm(sendLight, "send-window-light.png");
                sendLight.UpdateReceiverSubtitle(NearbyShare.ShareHotspot.BusyMessage);
                RenderForm(sendLight, "send-channel-busy.png");
                sendLight.UpdateReceiverSubtitle("HuaweiShare-PC · 附近可接收");
                RenderForm(sendLight, "send-channel-recovered.png");
                sendLight.OpenSettings();
                RenderForm(sendLight, "settings-light.png");
                sendLight.OpenNearbyAccount();
                if (!sendLight.CanAutoAccept) throw new Exception("Expected a verified local link.");
                RenderForm(sendLight, "nearby-linked.png");
                sendLight.UpdateAccountState(new(AccountTrustLevel.Unavailable, "", true,
                    "HMS 核验失败（9），收件需确认。"));
                if (sendLight.CanAutoAccept) throw new Exception("Unverified state retained auto-accept.");
                // RenderForm hides the window. Reopen the page just as the user would.
                sendLight.OpenNearbyAccount();
                RenderForm(sendLight, "nearby-unavailable.png");
                sendLight.OpenSettings();
                sendLight.FitTo(new Rectangle(0, 0, 800, 620), new Point(780, 610));
                RenderForm(sendLight, "settings-short.png");
            }
            using (var sendDark = new ShareSendForm(settings, () => Task.CompletedTask, () => Task.CompletedTask, _ => { }, () => true, PopupTheme.Dark, preview: true))
            {
                sendDark.PopulateSampleForRenderTest(files, sampleDevices, trust);
                RenderForm(sendDark, "send-window-dark.png");
            }
        }
        finally { samples.Delete(true); }
        foreach (var (theme, suffix) in new[] { (PopupTheme.Light, "light"), (PopupTheme.Dark, "dark") })
        {
            using var toastPending = new IncomingToastForm(theme, preview: true);
            var pending = toastPending.ShowPendingApprovalAsync(new IncomingApprovalRequest(
                "0001", "Pura 80 Pro", IncomingOfferKind.Files,
                [new OfferedFile("IMG_20261215.jpg", 4_850_000), new OfferedFile("设计说明.pdf", 1_240_000)],
                6_090_000, null, true, "同账号已配对手机容器核验通过"), () => { });
            RenderForm(toastPending, $"toast-pending-trusted-{suffix}.png");
            if (pending.IsCompleted) throw new Exception("Expected manual confirmation");
            toastPending.DismissPending();
            if (!pending.IsCompletedSuccessfully || pending.Result) throw new Exception("Dismissal must decline");
            toastPending.ShowTransferringState(autoAccepted: false);
            toastPending.UpdateProgress(new TransferProgress("0001", true, 3_897_600, 6_090_000, 42_500_000, 64, "IMG_20261215.jpg"));
            RenderForm(toastPending, $"toast-progress-{suffix}.png");
        }
        using (var toastTextDark = new IncomingToastForm(PopupTheme.Dark, preview: true))
        {
            toastTextDark.ShowCompleted(new CompletedBatchResult(
                "0002", true, IncomingOfferKind.Text, "Pura 80 Pro",
                @"D:\Downloads\HuaweiShareLocal\Example",
                [new ReceivedFileRecord(1, "Text-20261215.txt", 48, "AA")],
                "https://developer.huawei.com/consumer/cn/design/", AutoAccepted: true));
            RenderForm(toastTextDark, "toast-text-completed-dark.png");
        }
        Console.WriteLine("[PASS] 浅色、深色托盘面板和收件弹窗离屏渲染验证");
    }

    public static async Task<int> RunLiveHardwareCheckAsync(string? reportPath = null, bool includeElevated = true)
    {
        Console.WriteLine(includeElevated ? "=== HuaweiShare Desktop 真实硬件与 UAC 跨权限引擎实测 ===" :
            "=== HuaweiShare Desktop 普通权限附近接收硬件检查 ===");
        string tempDir = Path.Combine(Path.GetTempPath(), "huaweishare-live-hw-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "HuaweiShare.exe");

        static int CountDirectUp() => NearbyShare.ShareHotspot.ActiveCount;

        int directBefore = CountDirectUp();

        try
        {
            AccountTrustSnapshot trust;
            // 1. Non-admin WinRtExtended live hardware check
            var winRtReady = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var winRtError = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var settingsWinRt = new ShareSettings { DisplayName = "Live-WinRT", ReceiveDirectory = tempDir };
            await using (var client = new ReceiverEngineClient(settingsWinRt, new ReceiverCallbacks
            {
                OnIncomingApprovalAsync = (_, _) => Task.FromResult(false),
                OnStateChanged = (st, msg) =>
                {
                    if (st == "ready") winRtReady.TrySetResult(msg);
                    else if (st == "error") winRtError.TrySetResult(msg);
                }
            }))
            {
                await client.StartInProcessAsync(RadioBackendKind.WinRtExtended);
                var finished = await Task.WhenAny(winRtReady.Task, winRtError.Task, Task.Delay(TimeSpan.FromSeconds(25)));
                if (finished == winRtError.Task)
                    throw new IOException($"WinRtExtended 启动报错：{await winRtError.Task}");
                if (finished != winRtReady.Task)
                    throw new TimeoutException("WinRtExtended 硬件广播启动超时。");
                string winRtMsg = await winRtReady.Task;
                if (IncomingTrustVerifier.HasLocalPhoneLink && client.AccountObserver == null)
                    throw new IOException("接收服务无法启动已配对手机监听。");
                using var monitor = new NearbyAccountMonitor(() => client.AccountObserver);
                trust = await monitor.RefreshAsync() ?? throw new IOException("本机账号检查没有返回状态。");
                Console.WriteLine($"[INFO] HMS TrustSnapshot: Level={trust.Level}, Summary={trust.Summary}");
                monitor.SetSession(isLocked: true);
                if (monitor.CanAccept(true, true)) throw new IOException("锁屏后未清除自动接收状态。");
                Console.WriteLine($"[PASS] 已启动接收服务，配对监听={client.AccountObserver != null}，模拟锁屏已暂停自动接收");
                int directWhileWinRt = CountDirectUp();
                if (directWhileWinRt != directBefore) throw new IOException("待机广播期间直连网卡状态发生变化。");
                Console.WriteLine($"[PASS] WinRtExtended 真实硬件启动就绪: {winRtMsg} (DirectBefore={directBefore}, DirectUp={directWhileWinRt})");
                await Task.Delay(1000);
                await client.StopAsync();
            }
            int directAfterWinRt = CountDirectUp();
            if (directAfterWinRt != directBefore)
                throw new IOException($"WinRtExtended 停止后直连网卡状态发生变化 (DirectUp={directAfterWinRt})");
            Console.WriteLine($"[PASS] 普通权限蓝牙待机未占用额外的 Wi-Fi 直连网卡 (DirectAfter={directAfterWinRt})");

            if (!includeElevated) return 0;

            // 2. Real UAC-elevated IntelExtended worker across split-token Named Pipe
            var intelReady = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var intelError = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var settingsIntel = new ShareSettings { DisplayName = "Live-Intel", ReceiveDirectory = tempDir, AutoAcceptTrustedSameAccount = true };
            string intelMsg;
            int directWhileIntel;
            await using (var client = new ReceiverEngineClient(settingsIntel, new ReceiverCallbacks
            {
                OnStateChanged = (st, msg) =>
                {
                    if (st == "ready") intelReady.TrySetResult(msg);
                    else if (st == "error") intelError.TrySetResult(msg);
                }
            }))
            {
                await client.StartElevatedWorkerAsync(exe, loopbackNoRunAs: false);
                var finished = await Task.WhenAny(intelReady.Task, intelError.Task, Task.Delay(TimeSpan.FromSeconds(30)));
                if (finished == intelError.Task)
                    throw new IOException($"UAC 增强引擎启动报错：{await intelError.Task}");
                if (finished != intelReady.Task)
                    throw new TimeoutException("UAC 增强引擎 IntelExtended 启动超时。");
                intelMsg = await intelReady.Task;
                directWhileIntel = CountDirectUp();
                Console.WriteLine($"[PASS] UAC 提权 IntelExtended 真实硬件引擎就绪: {intelMsg} (DirectUp={directWhileIntel})");
                await Task.Delay(2000);
                await client.StopAsync();
            }
            int directAfterIntel = CountDirectUp();
            if (directWhileIntel != directBefore || directAfterIntel != directBefore)
                throw new IOException("增强广播待机改变了直连网卡状态。");
            Console.WriteLine($"[PASS] 增强广播待机未额外占用直连网卡 (DirectAfter={directAfterIntel})");

            var report = new
            {
                timestamp = DateTimeOffset.UtcNow,
                exePath = exe,
                trust = new { level = trust.Level.ToString(), trust.SdkVersion, trust.HasPhoneLink, trust.Summary },
                pairedObserverRequired = trust.HasPhoneLink,
                winRtExtended = new { readyMessage = await winRtReady.Task, directAfterStop = directAfterWinRt },
                elevatedIntelExtended = new { readyMessage = intelMsg, directWhileActive = directWhileIntel, directAfterStop = directAfterIntel }
            };
            string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
            if (!string.IsNullOrWhiteSpace(reportPath))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(reportPath))!);
                File.WriteAllText(reportPath, json);
            }
            Console.WriteLine("[PASS] 真实硬件与 UAC 跨权限引擎实测全部通过！");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] LiveHardwareCheck: {ex}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    public static async Task<int> RunLiveSendWhileReceivingCheckAsync(string filePath, string targetId)
    {
        if (targetId.Length != 16 || !targetId.All(char.IsAsciiHexDigit) || !File.Exists(filePath)) return 2;
        Console.WriteLine("=== HuaweiShare Desktop 后台接收中切换 PC→手机发送实测 ===");
        string tempDir = Path.Combine(Path.GetTempPath(), "huaweishare-live-send-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        static int CountDirectUp() => NearbyShare.ShareHotspot.ActiveCount;
        static async Task WaitDirectClearAsync()
        {
            for (int i = 0; i < 40 && CountDirectUp() > 0; i++)
                await Task.Delay(250);
        }

        var settings = new ShareSettings { DisplayName = "LiveSend-PC", ReceiveDirectory = tempDir, ReceivingEnabled = true };
        var ready1 = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var ready2 = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        int phase = 1;

        await using var engine = new ReceiverEngineClient(settings, new ReceiverCallbacks
        {
            OnStateChanged = (st, msg) =>
            {
                if (st == "ready")
                {
                    if (phase == 1) ready1.TrySetResult(msg);
                    else ready2.TrySetResult(msg);
                }
            }
        });

        try
        {
            await WaitDirectClearAsync();
            // 1. Start background IntelExtended receiver (exact default desktop state)
            await engine.StartInProcessAsync(RadioBackendKind.Auto);
            string msg1 = await ready1.Task.WaitAsync(TimeSpan.FromSeconds(25));
            Console.WriteLine($"[PASS] 后台接收已就绪: {msg1} (DirectUp={CountDirectUp()})");

            // 2. Scan nearby phone WHILE background receiver is active (same as ShareSendForm.ScanDevicesAsync)
            using var scanCts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var found = await PhoneDiscovery.ScanAsync(scanCts.Token, invite: true, seconds: 6);
            var target = PhoneGatt.SelectTargetCandidate(found, targetId)
                ?? throw new IOException("未发现指定的手机，本次没有发送。");
            Console.WriteLine($"[PASS] 后台接收运行期间发现指定手机 (reports={target.Reports})");

            // 3. Pause receiver & release Wi-Fi Direct before sending (exact ShareSendForm.StartSendAsync flow)
            await engine.StopAsync();
            await WaitDirectClearAsync();
            Console.WriteLine($"[PASS] 已暂停后台接收并释放 Wi-Fi Direct (DirectUp={CountDirectUp()})");

            // 4. Send file/folder to phone
            using var sendCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            using var batch = new SendBatch([filePath], settings.DisplayName, preserveSubdirectories: false);
            bool sent = await PhoneGatt.SendBatchAsync(
                target.Id, batch,
                s => Console.WriteLine($"  [send] {s}"),
                p => Console.WriteLine($"  [progress] {p.Percent}% ({p.BytesTransferred}/{p.TotalBytes} B)"),
                sendCts.Token,
                recentCandidate: target);
            if (!sent) throw new IOException("手机拒收或取消了传输。");
            Console.WriteLine($"[PASS] PC→手机发送完成 ({batch.Count} 项, {batch.TotalBytes} B)");

            // 5. Resume background receiver automatically
            await WaitDirectClearAsync();
            phase = 2;
            await engine.StartInProcessAsync(RadioBackendKind.Auto);
            string msg2 = await ready2.Task.WaitAsync(TimeSpan.FromSeconds(25));
            Console.WriteLine($"[PASS] 发送后后台接收自动恢复就绪: {msg2}");
            await engine.StopAsync();
            await WaitDirectClearAsync();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] LiveSendWhileReceiving: {ex}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    public static async Task<int> RunLiveNegotiateWhileReceivingCheckAsync(string targetId)
    {
        if (targetId.Length != 16 || !targetId.All(char.IsAsciiHexDigit)) return 2;
        Console.WriteLine("=== HuaweiShare Desktop 后台接收中切换 PC→手机 RFCOMM/FE35 建链实测 ===");
        string tempDir = Path.Combine(Path.GetTempPath(), "huaweishare-live-neg-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        static int CountDirectUp() => NearbyShare.ShareHotspot.ActiveCount;
        static async Task WaitDirectClearAsync()
        {
            for (int i = 0; i < 40 && CountDirectUp() > 0; i++)
                await Task.Delay(250);
        }

        var settings = new ShareSettings { DisplayName = "LiveNeg-PC", ReceiveDirectory = tempDir, ReceivingEnabled = true };
        var ready1 = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var ready2 = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        int phase = 1;

        await using var engine = new ReceiverEngineClient(settings, new ReceiverCallbacks
        {
            OnStateChanged = (st, msg) =>
            {
                if (st == "ready")
                {
                    if (phase == 1) ready1.TrySetResult(msg);
                    else ready2.TrySetResult(msg);
                }
            }
        });

        try
        {
            await WaitDirectClearAsync();
            await engine.StartInProcessAsync(RadioBackendKind.Auto);
            string msg1 = await ready1.Task.WaitAsync(TimeSpan.FromSeconds(25));
            Console.WriteLine($"[PASS] 后台接收已就绪: {msg1} (DirectUp={CountDirectUp()})");

            using var scanCts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var found = await PhoneDiscovery.ScanAsync(scanCts.Token, invite: true, seconds: 6);
            var target = PhoneGatt.SelectTargetCandidate(found, targetId)
                ?? throw new IOException("未发现指定的手机。");
            Console.WriteLine($"[PASS] 后台接收运行期间发现指定手机 (reports={target.Reports})");

            await engine.StopAsync();
            await WaitDirectClearAsync();
            Console.WriteLine($"[PASS] 已暂停后台接收并释放 Wi-Fi Direct (DirectUp={CountDirectUp()})");

            using var negCts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var (transportName, elapsedMs) = await PhoneGatt.VerifyLiveNegotiateAsync(target, negCts.Token);
            Console.WriteLine($"[PASS] {transportName} 公钥摘要/挑战/Wi-Fi Direct 能力协商完成 ({elapsedMs} ms)");

            await WaitDirectClearAsync();
            phase = 2;
            await engine.StartInProcessAsync(RadioBackendKind.Auto);
            string msg2 = await ready2.Task.WaitAsync(TimeSpan.FromSeconds(25));
            Console.WriteLine($"[PASS] 协商后后台接收自动恢复就绪: {msg2}");
            await engine.StopAsync();
            await WaitDirectClearAsync();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] LiveNegotiateWhileReceiving: {ex}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
