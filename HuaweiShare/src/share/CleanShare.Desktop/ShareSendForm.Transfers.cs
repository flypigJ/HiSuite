using CleanShare.LiveProbe;
using HmsDiscovery;
using NearbyShare;

namespace CleanShare.Desktop;

internal sealed partial class ShareSendForm
{
    private int trustRevision;

    internal Task PresentFromTray(Point? icon, Func<Task<List<DiscoveredDeviceView>>>? discover = null)
    {
        // Set the search state before composing the first visible frame. The
        // lookup runs asynchronously and must never hold the window closed.
        var refresh = RefreshAllAsync(discover);
        Present(icon);
        return refresh;
    }

    private async Task RefreshAllAsync(Func<Task<List<DiscoveredDeviceView>>>? discover = null)
    {
        if ((IsPreview && discover == null) || IsDisposed || Locked || scanning ||
            view is not (View.Home or View.Recipients or View.Settings)) return;
        await ScanDevicesAsync(RefreshTrustSnapshotAsync(), discover);
    }

    private async Task RefreshTrustSnapshotAsync()
    {
        if (IsPreview || IsDisposed) return;
        if (accountMonitor != null) await accountMonitor.RefreshAsync();
        else
        {
            try { UpdateAccountState(await IncomingTrustVerifier.QueryTrustSnapshotAsync(lifetime.Token)); }
            catch { UpdateAccountState(null); }
        }
    }

    internal void UpdateAccountState(AccountTrustSnapshot? state)
    {
        if (IsDisposed) return;
        var previous = trustSnapshot;
        trustSnapshot = state;
        if (state is null or { Level: AccountTrustLevel.Unavailable } ||
            previous is { Level: not AccountTrustLevel.Unavailable } &&
            (previous.Level != state.Level || previous.HasPhoneLink != state.HasPhoneLink))
        {
            trustRevision++;
            pendingPhoneLink?.Cancel();
            if (view == View.Confirm && returnView == View.NearbyAccount)
            {
                confirmation = null;
                view = returnView;
                note = "手机或账号状态已变化，请重新核验。";
            }
            else if (view == View.NearbyAccount) note = "";
            if (LocalPeer?.IsLinked == true) selectedDeviceId = null;
            for (int i = 0; i < devices.Count; i++)
                devices[i] = devices[i].WithoutTrust();
        }
        if (!Visible) return;
        if (view is View.Settings or View.Recipients ||
            !inspecting && !sending && view is View.Home or View.NearbyAccount)
            Render(true);
    }

    internal async Task ScanDevicesAsync(Task? verification = null, Func<Task<List<DiscoveredDeviceView>>>? discover = null)
    {
        if (scanning || IsDisposed) return;
        int revision = trustRevision;
        scanning = true;
        if (Visible) Render();
        try
        {
            if (!Visible)
            {
                await Task.Yield();
                if (IsDisposed) return;
            }
            var found = await (discover ?? DiscoverAsync)();
            if (verification != null) await verification;
            if (IsDisposed) return;
            // A scan that crossed a lock, suspend or trust reset is useful for
            // manual nearby sharing only, even if the user has since unlocked.
            bool current = revision == trustRevision && LocalAccountVerified;
            bool wasLinked = LocalPeer?.IsLinked == true;
            devices.Clear();
            foreach (var peer in found)
                devices.Add(!current ? peer.WithoutTrust() : peer with { IsLinked = CanAutoAccept && peer.IsLinked });
            selectedDeviceId = wasLinked && LocalPeer?.IsLinked != true ? null : SelectOnDiscovery(selectedDeviceId, devices);
            localNotice = devices.Count == 0 ? "请解锁手机，开启蓝牙、WLAN 和华为分享。" : "";
        }
        catch
        {
            devices.Clear();
            cachedCandidates.Clear();
            selectedDeviceId = null;
            localNotice = "搜索未完成，请检查蓝牙和附近设备权限。";
        }
        finally
        {
            scanning = false;
            if (!IsDisposed && Visible && (view == View.NearbyAccount || view is View.Home or View.Recipients)) Render();
        }
    }

    private async Task<List<DiscoveredDeviceView>> DiscoverAsync()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        cts.CancelAfter(TimeSpan.FromSeconds(15));
        AccountScan? accountScan = null;
        try { accountScan = await AccountScan.StartAsync(cts.Token); } catch { }
        using var scope = accountScan;
        var found = await Task.Run(() => PhoneDiscovery.ScanAsync(cts.Token, invite: true, account: accountScan, seconds: 6));
        AccountMatches? matches = null;
        if (accountScan != null)
        {
            try { matches = await accountScan.FinishAsync(cts.Token); } catch { }
        }

        cachedCandidates.Clear();
        var now = DateTimeOffset.UtcNow;
        var result = new List<DiscoveredDeviceView>();
        foreach (var p in found.Where(x => x.CanConnect)
                     .GroupBy(x => x.Id, StringComparer.OrdinalIgnoreCase)
                     .Select(g => PhoneGatt.SelectTargetCandidate(g, g.Key))
                     .OfType<PhoneCandidate>()
                     .OrderByDescending(x => matches?.IsCandidate(x.Address, x.AddressType) == true)
                     .ThenByDescending(x => x.Reports))
        {
            bool same = matches?.IsCandidate(p.Address, p.AddressType) == true;
            cachedCandidates[p.Id] = (p, now);
            result.Add(new DiscoveredDeviceView(p.Id, p.Name ?? $"华为设备 {p.Id[..Math.Min(4, p.Id.Length)]}", same, p.CanConnect, p.Reports,
                matches?.CanAssociate(p.Address, p.AddressType) == true,
                matches?.IsLinked(p.Address, p.AddressType) == true));
        }
        return result;
    }

    private async Task StartSendAsync()
    {
        if (Locked || scanning || !HasContent || LocalPeer is not { } peer ||
            KeepSelection(selectedDeviceId, devices) is not { } target) return;
        string[] paths = selectedPaths.ToArray();
        string? text = pendingTextPayload;
        string name = text != null ? "剪贴板文本" : Summary(paths);
        var record = new ShareTransfer(DateTimeOffset.Now, name, peer.Name, false, TransferResult.Failed);
        var outcome = TransferResult.Failed;
        sending = true;
        percent = 0;
        progressText = "正在准备文件…";
        using var source = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        activeSendCts = source;
        var ct = source.Token;
        bool receiverPaused = false;
        Render();
        try
        {
            using var batch = await Task.Run(() => text != null ? SendBatch.FromText(text, settings.DisplayName)
                : new SendBatch(paths, settings.DisplayName, preserveSubdirectories: settings.PreserveSubdirectories), ct);
            ct.ThrowIfCancellationRequested();
            if (pauseReceiverForSend != null)
            {
                Report("正在准备发送…", 0);
                await pauseReceiverForSend(ct);
                receiverPaused = true;
            }
            ct.ThrowIfCancellationRequested();
            PhoneCandidate? recent = cachedCandidates.TryGetValue(target, out var cached) &&
                DateTimeOffset.UtcNow - cached.SeenUtc <= TimeSpan.FromSeconds(120) ? cached.Candidate : null;
            var update = new Progress<(string Message, int Percent)>(p =>
            {
                if (source == activeSendCts && !ct.IsCancellationRequested) Report(p.Message, p.Percent);
            });
            void Post(string message, int value) => ((IProgress<(string, int)>)update).Report((message, value));
            bool ok = await Task.Run(() => PhoneGatt.SendBatchAsync(target, batch, message => Post(message, 0),
                p => Post($"{p.Percent}% · {PopupTheme.FormatBytes(p.BytesTransferred)} / {PopupTheme.FormatBytes(p.TotalBytes)}\n" +
                    PopupTheme.FormatSpeed(p.BytesPerSecond), p.Percent), ct, recent), ct);
            if (ok)
            {
                outcome = TransferResult.Completed;
                localNotice = $"已发送 {batch.Count} 项至 {peer.Name}。";
                selectedPaths.Clear();
                pendingTextPayload = null;
            }
            else
            {
                outcome = TransferResult.Declined;
                localNotice = "对方拒绝或取消了接收。";
            }
        }
        catch (OperationCanceledException)
        {
            outcome = ct.IsCancellationRequested ? TransferResult.Cancelled : TransferResult.Failed;
            localNotice = ct.IsCancellationRequested ? "已取消发送。" : "连接超时，请重新搜索。";
        }
        catch (IOException ex) when (ex.Message == ShareHotspot.BusyMessage || ex is ChannelRefusedException)
        { localNotice = ex.Message; }
        catch (IOException) { localNotice = "请检查文件是否可读、设备是否在线。"; }
        catch (Exception ex) { localNotice = $"发送未完成。{ex.Message}"; }
        finally
        {
            history.Add(record with { Result = outcome });
            activeSendCts = null;
            if (receiverPaused && resumeReceiverAfterSend != null)
            {
                try { await resumeReceiverAfterSend(); }
                catch { localNotice += " 附近接收未恢复，请重新开启。"; }
            }
            sending = false;
            Render();
        }
    }
}
