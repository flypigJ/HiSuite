using CleanShare.LiveProbe;
using HmsDiscovery;

namespace CleanShare.Desktop;

internal sealed partial class ShareSendForm
{
    private CancellationTokenSource? pendingPhoneLink;

    internal void OpenNearbyAccount()
    {
        if (Locked || inspecting) return;
        Go(View.NearbyAccount);
        if (!IsPreview) _ = CheckLocalAccountAsync();
    }

    private async Task CheckLocalAccountAsync()
    {
        if (inspecting || Locked || IsDisposed || IsPreview) return;
        inspecting = true;
        note = "";
        Render(true);
        try
        {
            await RefreshTrustSnapshotAsync();
            if (view == View.NearbyAccount && !scanning && !IsDisposed &&
                trustSnapshot is { Level: AccountTrustLevel.VerifiedUnlinked, HasPhoneLink: false })
                await ScanDevicesAsync();
        }
        finally
        {
            inspecting = false;
            if (!IsDisposed && (view == View.NearbyAccount)) Render(true);
        }
    }

    private void NearbyAccount()
    {
        Heading("附近手机关联", Back);
        bool linked = CanAutoAccept;
        bool verified = LocalAccountVerified;
        bool hasLink = trustSnapshot?.HasPhoneLink ?? (!IsPreview && IncomingTrustVerifier.HasLocalPhoneLink);
        bool busy = scanning || linking || inspecting;
        Identity("\uE77B", "华为账号", inspecting ? "正在检查登录状态…" :
            verified ? "本机账号已核验" : "本机账号暂未核验");
        if (linked)
        {
            var phone = devices.Where(p => p.IsLinked && p.CanConnect).ToArray();
            Row("phone.png", phone.Length == 1 ? phone[0].Name : "已关联的手机", "已通过本机配对核验");
            Toggle("\uE73E", "自动接收这台手机的文件", settings.AutoAcceptTrustedSameAccount,
                value => settings.AutoAcceptTrustedSameAccount = value,
                enabled: !busy && (settings.ReceivingEnabled || settings.AutoAcceptTrustedSameAccount));
            Note(settings.ReceivingEnabled
                ? "手机靠近或电脑唤醒时自动核验。每次收件会再检查连接和账号，无法确认时会询问你。"
                : "请先在设置中开启后台接收附近分享。");
        }
        else if (!verified)
        {
            Row(ShareIcons.Nearby, "附近分享", hasLink ? "原关联暂未核验 · 手动确认" : "接收时手动确认");
            ReceiverStatus(inspecting ? "正在通过 HMS Core 核验账号…" :
                trustSnapshot?.Summary ?? "核验本机账号后，可关联已配对的同账号手机。");
        }
        else if (!hasLink)
        {
            var candidates = devices.Where(p => p.CanConnect && p.IsSameAccount && p.CanAssociate).ToList();
            if (candidates.Count == 0)
                Note(busy ? "正在查找同账号手机…" : "请在 Windows 蓝牙中配对手机，解锁手机并开启华为分享，然后重新搜索。");
            foreach (var phone in candidates)
            {
                string hint = "点击关联";
                if (candidates.Count(p => p.Name == phone.Name) > 1)
                    hint += " · " + phone.Id[^Math.Min(phone.Id.Length, 4)..];
                int revision = trustRevision;
                Row("phone.png", phone.Name, hint, () => Ask("关联同账号手机",
                    $"要关联“{phone.Name}”吗？将通过蓝牙核验这台手机。关联后可单独开启自动接收。",
                    "关联", () => LinkPhoneAsync(phone, revision)), RowEnd.More).Enabled = !busy;
            }
        }
        else Note("原关联暂未核验。请检查手机配对和登录状态，或移除关联后重新选择。");

        if (hasLink)
        {
            int revision = trustRevision;
            StartCard();
            Row("\uE785", "移除同账号关联", click: () => Ask("移除同账号关联",
                "自动接收将关闭，系统蓝牙配对会保留。", "移除", async () =>
                {
                    if (IsPreview || IsDisposed || revision != trustRevision || accountMonitor?.Blocked == true) return;
                    settings.AutoAcceptTrustedSameAccount = false;
                    settings.Save();
                    accountMonitor?.Reset();
                    AccountScan.Forget();
                    await onSettingsChanged();
                    await RefreshTrustSnapshotAsync();
                }), end: RowEnd.More).Enabled = !busy;
        }
        FooterButton(linking ? "正在关联…" : busy ? "正在检查…" :
            verified && !hasLink ? "重新搜索" : "重新核验", async () => await CheckLocalAccountAsync(), !busy);
    }

    private async Task LinkPhoneAsync(DiscoveredDeviceView candidate, int revision)
    {
        if (IsPreview || IsDisposed || Locked || scanning || !candidate.CanAssociate || !candidate.IsSameAccount ||
            revision != trustRevision || accountMonitor?.Blocked == true) return;
        linking = true;
        try
        {
            await RefreshTrustSnapshotAsync();
            if (IsDisposed || revision != trustRevision || !devices.Contains(candidate))
            {
                note = "手机或账号状态已变化，请重新搜索。";
                return;
            }
            if (trustSnapshot is not { Level: AccountTrustLevel.VerifiedUnlinked, HasPhoneLink: false })
            {
                note = trustSnapshot?.Summary ?? "请先核验本机华为账号。";
                return;
            }
            settings.AutoAcceptTrustedSameAccount = false;
            settings.Save();
            note = "正在与所选手机建立关联…";
            Render(true);
            int code;
            using (var attempt = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token))
            {
                pendingPhoneLink = attempt;
                try
                {
                    code = await Task.Run(() => PhoneGatt.RunAsync(candidate.Id, remember: true, cancellation: attempt.Token), attempt.Token);
                    attempt.Token.ThrowIfCancellationRequested();
                }
                finally { pendingPhoneLink = null; }
            }
            if (IsDisposed) return;
            accountMonitor?.Reset();
            await onSettingsChanged();
            await RefreshTrustSnapshotAsync();
            if (code != 0 || !CanAutoAccept)
            {
                note = "未能确认关联，请检查蓝牙配对和手机可见性。";
                return;
            }
            note = $"已关联 {candidate.Name}。自动接收需单独开启。";
        }
        catch (OperationCanceledException) { note = "手机或账号状态已变化，请重新核验。"; }
        catch { note = "未完成关联，请检查设备状态。"; }
        finally { linking = false; if (!IsDisposed) Render(true); }
    }
}
