using CommShare.Desktop;
using HmsDiscovery;

namespace CommShare;

internal static partial class PopupChecks
{
    private static void CheckAccountTrust()
    {
        static bool Complete(Task<bool> task)
        {
            long due = Environment.TickCount64 + 2000;
            while (!task.IsCompleted && Environment.TickCount64 < due) Pump(10);
            if (!task.IsCompleted) throw new Exception("Account state refresh stalled.");
            return task.GetAwaiter().GetResult();
        }

        var policy = new AutoConnectPolicy(AutoConnectMode.SameAccount);
        if (policy.RecordSessionEnd("bluetooth-lost", false, false, 1000, accountSession: true) != 3000 ||
            policy.RecordSessionEnd("bluetooth-lost", false, false, 4000, accountSession: true) != null ||
            policy.RecordSessionEnd("account-mismatch", false, false, 7000, accountSession: true) != null || !policy.Paused)
            throw new Exception("Unexpected same-account retry policy.");

        int queries = 0, sharing = 0, radio = 0;
        var success = new AccountTrustSnapshot(AccountTrustLevel.VerifiedUnlinked, "test", false, "本机已核验");
        var reply = new TaskCompletionSource<AccountTrustSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        var trust = new AutoConnectTrust(CancellationToken.None, _ => { queries++; return reply.Task; });
        using var discovery = new PhoneDiscovery(trust);
        var seed = new NearbyDevice("test", "00:00:00:00:00:01") { AccountCandidate = true };
        discovery.SeedAccountCandidate(seed);
        if (discovery.Snapshot().Devices.Length != 1) throw new Exception("Missing background phone fixture.");
        trust.Changed += () => { if (!AutoConnectTrust.Verified(trust.Snapshot)) discovery.InvalidateAccount(); };
        using var coordinator = new AutoConnectCoordinator(AutoConnectMode.SameAccount, () => true, () => true,
            () => false, () => true, _ => sharing++, _ => { }, action => action(), _ =>
            {
                radio++;
                return Task.FromResult(WifiReadiness.Unchanged);
            }, trust);
        coordinator.Start();
        var menuQuery = trust.CheckAsync(CancellationToken.None, refresh: true);
        reply.SetException(new HmsLoginStatusException(9));
        if (Complete(menuQuery) || queries != 1 || trust.Snapshot?.LoginStatus != 9 || radio != 0 ||
            sharing != 0 || discovery.Snapshot().Devices.Length != 0 || coordinator.Mode != AutoConnectMode.SameAccount)
            throw new Exception("Rejected HMS session did not fall back to manual discovery.");
        coordinator.NotifyManualStop();
        reply = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var stale = trust.CheckAsync(CancellationToken.None, refresh: true);
        trust.ReportFailure(new HmsAccountException("timeout") { TimedOut = true });
        reply.SetResult(success);
        if (Complete(stale) || trust.Snapshot?.TimedOut != true)
            throw new Exception("A stale success overrode the current failure.");
        if (!Complete(trust.CheckAsync(CancellationToken.None, refresh: true)) || sharing != 0 || radio != 0)
            throw new Exception("Account recovery must respect manual pause.");
    }
}
