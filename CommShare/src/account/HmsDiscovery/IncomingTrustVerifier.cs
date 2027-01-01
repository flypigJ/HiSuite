using System.Security.Cryptography;
using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;

namespace HmsDiscovery;

public enum AccountTrustLevel
{
    Unavailable = 0,
    VerifiedUnlinked = 1,
    VerifiedAndLinked = 2,
}

public sealed record AccountTrustSnapshot(
    AccountTrustLevel Level,
    string SdkVersion,
    bool HasPhoneLink,
    string Summary)
{
    public uint? LoginStatus { get; init; }
    public bool TimedOut { get; init; }

    public static AccountTrustSnapshot Unavailable(Exception ex)
    {
        uint? status = (ex as HmsLoginStatusException)?.Status;
        bool timedOut = ex is HmsAccountException { TimedOut: true };
        string summary = status switch
        {
            1 => "本机华为账号未登录，可手动连接手机",
            9 => "本机账号未核验（HMS 返回 9），可手动连接手机",
            _ when timedOut => "本机账号核验超时，可手动连接手机",
            _ => "本机账号暂时不可用，可手动连接手机"
        };
        return new AccountTrustSnapshot(AccountTrustLevel.Unavailable, "", false, summary)
            { LoginStatus = status, TimedOut = timedOut };
    }
}

public sealed record IncomingTrustDecision(
    bool Trusted,
    string Reason);

public static class IncomingTrustVerifier
{
    private const string ContainerProperty = "System.Devices.Aep.ContainerId";

    public static bool HasLocalPhoneLink => PhoneLink.Exists || PhoneLink.ContainerTagExists;

    public static async Task<AccountTrustSnapshot> QueryTrustSnapshotAsync(CancellationToken token = default,
        PassiveAccountObserver? observer = null)
    {
        try
        {
            using var session = await AccountSession.OpenAsync(token);
            if (!session.IsValidNonAnonymous)
            {
                observer?.Invalidate();
                return new AccountTrustSnapshot(AccountTrustLevel.Unavailable, session.SdkVersion, HasLocalPhoneLink,
                    "本机账号未核验，可手动连接手机");
            }

            bool saved = HasLocalPhoneLink;
            bool linked = false;
            HashSet<ulong> addresses = [];
            if (saved)
            {
                var device = await PhoneLink.ReadAsync(token);
                var tag = await PhoneLink.ReadContainerTagAsync(token);
                try
                {
                    var phones = await AccountScan.PairedAsync(true, token);
                    linked = device is { Length: 32 } && IsCurrentLink(session.Digest, phones, tag);
                    if (linked && observer != null)
                        addresses = PassiveAccountObserver.PairedAddresses(phones, await AccountScan.PairedAsync(false, token));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Missing Windows pairing information does not invalidate the local login.
                    linked = false;
                }
            }
            await session.VerifyUnchangedAsync(token);
            token.ThrowIfCancellationRequested();
            if (linked) observer?.Bind(session, addresses);
            else observer?.Invalidate();
            return new AccountTrustSnapshot(linked ? AccountTrustLevel.VerifiedAndLinked : AccountTrustLevel.VerifiedUnlinked,
                session.SdkVersion, saved, linked ? "本机账号和手机关联已核验" :
                saved ? "本机账号已核验，原手机关联未核验" : "本机账号已核验，尚未关联手机") { LoginStatus = 0 };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            observer?.Invalidate();
            return AccountTrustSnapshot.Unavailable(ex) with { HasPhoneLink = HasLocalPhoneLink };
        }
    }

    public static async Task<IncomingTrustDecision> VerifyIncomingGattPeerAsync(
        string gattDeviceId,
        AccountMatches? liveBroadcastMatches = null,
        CancellationToken token = default,
        PassiveAccountObserver? observer = null)
    {
        if (string.IsNullOrWhiteSpace(gattDeviceId))
            return new IncomingTrustDecision(false, "缺少来件蓝牙设备标识");

        try
        {
            using var session = await AccountSession.OpenAsync(token);
            if (!session.IsValidNonAnonymous)
                return new IncomingTrustDecision(false, "HMS 登录会话无效");

            byte[]? v1Tag = await PhoneLink.ReadAsync(token);
            byte[]? v2Tag = await PhoneLink.ReadContainerTagAsync(token);
            if (v1Tag == null || v2Tag == null)
                return new IncomingTrustDecision(false, "本机尚未建立同账号手机关联");

            using var ble = await BluetoothLEDevice.FromIdAsync(gattDeviceId).AsTask(token);
            if (ble == null)
                return new IncomingTrustDecision(false, "无法解析来件 BLE 设备");

            Guid? incomingContainer = null;
            try
            {
                var info = await DeviceInformation.CreateFromIdAsync(gattDeviceId, [ContainerProperty]).AsTask(token);
                if (info.Properties.TryGetValue(ContainerProperty, out object? rawCid) && rawCid is Guid cid && cid != Guid.Empty)
                    incomingContainer = cid;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { }

            var pairedPhones = await AccountScan.PairedAsync(true, token);
            await session.VerifyUnchangedAsync(token);

            return EvaluateIncomingTrust(
                hasValidSession: session.IsValidNonAnonymous,
                accountDigest: session.Digest,
                incomingLeAddress: ble.BluetoothAddress,
                incomingLeType: ble.BluetoothAddressType,
                incomingContainer: incomingContainer,
                incomingIsPaired: ble.DeviceInformation.Pairing.IsPaired,
                pairedClassicPhones: pairedPhones,
                savedV1Tag: v1Tag,
                savedV2ContainerTag: v2Tag,
                liveBroadcastMatches: observer != null ? observer.ForOffer(session) :
                    liveBroadcastMatches is { IsRecent: true } ? liveBroadcastMatches : null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new IncomingTrustDecision(false, $"同账号核验未通过：{ex.Message}");
        }
    }

    internal static bool IsCurrentLink(ReadOnlySpan<byte> digest,
        IReadOnlyList<(ulong Address, Guid Container)> phones, byte[]? tag)
    {
        if (digest.Length != 32 || phones.Count != 1 || tag is not { Length: 32 }) return false;
        var phone = phones[0];
        return phone.Container != Guid.Empty && phone.Address is > 0 and < 0xffffffffffff &&
            CryptographicOperations.FixedTimeEquals(tag, PhoneLink.ContainerTag(digest, phone.Address, phone.Container));
    }

    internal static IncomingTrustDecision EvaluateIncomingTrust(
        bool hasValidSession,
        ReadOnlySpan<byte> accountDigest,
        ulong incomingLeAddress,
        BluetoothAddressType incomingLeType,
        Guid? incomingContainer,
        bool incomingIsPaired,
        IReadOnlyList<(ulong Address, Guid Container)> pairedClassicPhones,
        byte[]? savedV1Tag,
        byte[]? savedV2ContainerTag,
        AccountMatches? liveBroadcastMatches)
    {
        if (!hasValidSession || accountDigest.Length != 32)
            return new IncomingTrustDecision(false, "HMS 官方登录未核验");

        if (savedV1Tag == null || savedV2ContainerTag == null)
            return new IncomingTrustDecision(false, "尚未关联本机同账号手机");

        if (pairedClassicPhones.Count != 1)
            return new IncomingTrustDecision(false, pairedClassicPhones.Count == 0 ? "未找到已配对手机" : "存在多部已配对手机，需手动确认");

        var phone = pairedClassicPhones[0];
        if (liveBroadcastMatches?.Rejected.Contains(incomingLeAddress) == true)
            return new IncomingTrustDecision(false, "蓝牙广播存在账号冲突");

        // The OS pairing binds this connection to the enrolled phone. Its
        // container alone does not tell us which account the phone uses now.
        if (!incomingIsPaired || incomingContainer == null || incomingContainer == Guid.Empty ||
            incomingContainer != phone.Container || !IsCurrentLink(accountDigest, pairedClassicPhones, savedV2ContainerTag))
            return new IncomingTrustDecision(false, "来件与已关联手机不一致，请手动确认");

        var endpoint = new Endpoint(incomingLeAddress, incomingLeType);
        if (liveBroadcastMatches == null || !liveBroadcastMatches.Linkable.Contains(endpoint) ||
            !liveBroadcastMatches.Devices.TryGetValue(endpoint, out ulong device))
            return new IncomingTrustDecision(false, "未收到这台手机当前的完整账号广播，请手动确认");

        if (!CryptographicOperations.FixedTimeEquals(savedV1Tag,
                PhoneLink.Tag(accountDigest, device, phone.Address, phone.Container)))
            return new IncomingTrustDecision(false, "当前设备与保留的账号关联不一致，请手动确认");

        return new IncomingTrustDecision(true, "当前账号、手机配对与设备关联核验通过");
    }
}
