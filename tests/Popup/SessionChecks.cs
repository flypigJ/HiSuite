using CommShare.Desktop;

namespace CommShare;

internal static partial class PopupChecks
{
    private static void CheckSession(SharingWindow popup)
    {
        SignalFrame latest = default;
        popup.TrayStatusChanged += next => latest = next;
        void Check(bool mobile, long sent, long received)
        {
            popup.ApplyTheme(PopupTheme.Dark);
            if (!latest.Connected || latest.ShowOnTaskbar != mobile ||
                latest.TrayText != "通信共享已连接" || popup.Usage != new LinkUsage(sent, received))
                throw new Exception($"Unexpected status: {latest}, {popup.Usage}.");
        }

        if (latest.TrayText != "通信共享未连接" || popup.Usage != null)
            throw new Exception("Unexpected initial tray state.");
        popup.ConnectSavedPhoneAsync().GetAwaiter().GetResult();
        Check(true, 0, 0);
        SharingGrant.AdvanceCounters(Traffic.Upload);
        Check(true, 256, 0);
        SharingGrant.AdvanceCounters(Traffic.Download);
        Check(true, 256, 2048);
        SharingGrant.WriteStatus("auto", "wifi-online");
        Check(false, 256, 2048);
        SharingGrant.WriteStatus("auto", "wifi-limited");
        Check(true, 256, 2048);
        popup.StopSharing();
        SharingGrant.AdvanceCounters(Traffic.Download);
        SharingGrant.Finish();
        popup.ApplyTheme(PopupTheme.Dark);
        if (popup.IsSessionActive || popup.Usage != new LinkUsage(256, 4096) || latest.TrayText != "通信共享未连接")
            throw new Exception("Last usage or disconnected status was lost after stopping.");
        popup.ConnectSavedPhoneAsync().GetAwaiter().GetResult();
        Check(true, 0, 0);
        popup.StopSharing();
        SharingGrant.Finish();
        popup.ApplyTheme(PopupTheme.Dark);
        var messages = new List<NetworkNotice>();
        popup.NetworkChanged += messages.Add;
        SharingGrant.DelayConnection = true;
        void Failure(string stage, int? code, string action, string expected, bool hint, string? validationIssue = null)
        {
            messages.Clear();
            popup.ConnectSavedPhoneAsync().GetAwaiter().GetResult();
            SharingGrant.Fail(stage, code, action, validationIssue);
            popup.ApplyTheme(PopupTheme.Dark);
            if (!Descendants(popup).Any(c => c.Text == expected) ||
                (hint ? !messages.SequenceEqual([NetworkNotice.CheckPhoneWifi]) : messages.Count > 0))
                throw new Exception($"Incorrect failure advice: {stage} / {action}, expected {expected}.");
        }
        Failure("direct-rejected", -426114923, "sharing", NetworkNotifications.PhoneWifiHint, true);
        Failure("phone-join", null, "sharing", NetworkNotifications.PhoneWifiHint, true);
        Failure("phone-join", -425917450, "sharing", "手机 Wi-Fi 冲突，请检查热点或投屏", false);
        Failure("phone-join", -425917744, "sharing", "手机获取直连地址超时", false);
        Failure("phone-join", -425917793, "sharing", "手机加入直连网络超时", false);
        Failure("phone-join", -425917460, "sharing", "手机直连失败（-425917460）", false);
        Failure("phone-join", -425917450, "wifi-off", "请开启电脑 Wi-Fi", false);
        Failure("interface-timeout", null, "sharing", NetworkNotifications.PhoneWifiHint, true);
        Failure("direct-rejected", -426114923, "wifi-off", "请开启电脑 Wi-Fi", false);
        Failure("mobile-rejected", 2, "sharing", "请关闭手机热点", false);
        Failure("bluetooth", null, "sharing", "请检查手机蓝牙", false);
        Failure("UnsupportedPeerValidationRequirement", null, "sharing", "暂不支持验证手机设备证书", false, "peer-certificate-chain");
        Failure("UnsupportedPeerValidationRequirement", null, "sharing", "手机设备信息压缩格式不兼容", false, "unnegotiated-compression");
        Failure("PeerClosed", null, "sharing", "未收到手机的设备验证确认", false, "missing-peer-ack");
        SharingGrant.DelayConnection = false;
        Console.WriteLine("Passed tray states, route changes, session totals, reset and connection failure hints.");
    }
}
