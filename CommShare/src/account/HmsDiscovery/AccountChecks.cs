using System.Security.Cryptography;
using Windows.Devices.Bluetooth;

namespace HmsDiscovery;

internal static class AccountChecks
{
    private sealed class CheckClock : TimeProvider
    {
        public long Now { get; set; }
        public override long GetTimestamp() => Now;
        public override long TimestampFrequency => 1;
    }

    internal static int Run()
    {
        static void Require(bool valid, string scenario)
        {
            if (!valid) throw new InvalidDataException(scenario);
        }

        Require(HmsRuntime.ServiceDirectory("\"D:\\System Apps\\HMS Core\\HMSCoreService.exe\" --service") ==
            @"D:\System Apps\HMS Core", "use the registered HMS installation");
        Require(HmsRuntime.ServiceDirectory(@"C:\Huawei\HMSCoreService.exe") == @"C:\Huawei", "unquoted service");
        foreach (string? invalid in new string?[] { null, @"HMSCoreService.exe", @"\\server\kit\HMSCoreService.exe",
            @"C:\Huawei\HMSCoreService.exe.old", @"C:\Huawei\Other.exe --service", "\"C:\\HMSCoreService.exe" })
        {
            try { HmsRuntime.ServiceDirectory(invalid); }
            catch (InvalidDataException) { continue; }
            throw new InvalidDataException("accepted invalid HMS service path");
        }

        var digest = SHA256.HashData("synthetic account"u8);
        var other = (byte[])digest.Clone();
        other[6] ^= 1;
        var share = new Endpoint(1, BluetoothAddressType.Random);
        var radar = new Endpoint(2, BluetoothAddressType.Random);
        byte[] device = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] frame = [14, 0, 0, 0, 0, 0, 0, 0, 0, 6, ..device[..6], 0x27, ..digest[..7]];
        byte[] companion = [0x2f, 3, 0, 3, ..device, 0];
        byte[] fdee = [0xee, 0xfd, 6, 5, 0xa9, ..digest[..2], 0, 0, 0x10, 0, 0, 0, 14, ..device];
        var hints = new AccountHints();
        hints.Add(share, companion, digest);
        hints.Add(share, frame, digest);
        hints.Add(radar, fdee, digest);
        static uint Unused(string _) => throw new InvalidOperationException("Unexpected account call");
        string[] single = ["synthetic", "123456"];
        Require(HmsAccount.SelectAccount(single, 9, Unused) == null, "unverified or unavailable SDK");
        Require(HmsAccount.SelectAccount(single, 1, Unused) == null, "explicit logout");
        var rejected = AccountTrustSnapshot.Unavailable(HmsAccountException.FromWorker(HmsAccountException.LoginFailure, "9"));
        var timeout = AccountTrustSnapshot.Unavailable(new HmsAccountException("timeout") { TimedOut = true });
        Require(rejected is { Level: AccountTrustLevel.Unavailable, LoginStatus: 9, TimedOut: false } &&
            timeout is { Level: AccountTrustLevel.Unavailable, LoginStatus: null, TimedOut: true },
            "HMS rejection and timeout must both disable account mode but remain distinguishable");
        Require(AccountTrustSnapshot.Unavailable(HmsAccountException.FromWorker(1, "9")).LoginStatus == null &&
            AccountTrustSnapshot.Unavailable(HmsAccountException.FromWorker(HmsAccountException.LoginFailure, "0")).LoginStatus == null,
            "unexpected worker exits cannot report a verified login or SDK rejection");
        Require(HmsAccount.SelectAccount(single, 0, _ => 0) == null, "failed negative control");
        Require(HmsAccount.SelectAccount(single, 0, n => n == "123456" ? 0u : 11u) == "123456", "current account");
        Require(HmsAccount.SelectAccount([..single, "987654"], 0, n => n.Length == 6 ? 0u : 11u) == null, "ambiguous account");
        var matches = hints.Resolve();
        Require(matches.AddressCount == 2 && matches.Devices[share] == matches.Devices[radar], "rotating addresses");
        Require(matches.Linkable.SetEquals([share]), "only the full share hint can enroll");
        Require(!matches.IsCandidate(1, BluetoothAddressType.Public), "address type");
        Guid id = Guid.NewGuid();
        var tag = PhoneLink.Tag(digest, matches.Devices[share], 3, id);
        var phones = new (ulong, Guid)[] { (3, id) };
        AccountScan.Link(matches, [], phones, other, tag);
        AccountScan.Link(matches, [], [(3, Guid.NewGuid())], digest, tag);
        AccountScan.Link(matches, [(1, id)], [(3, id), (4, id)], digest, tag);
        Require(matches.PairedPhoneCount == 0, "account change, pairing change or ambiguous container");
        AccountScan.Link(matches, [], phones, digest, tag);
        Require(matches.IsPairedPhone(3), "confirmed association");
        var windows = hints.Resolve();
        AccountScan.Link(windows, [(2, id)], phones, digest, null);
        Require(windows.IsPairedPhone(3), "Windows association");
        int before = hints.ObservationStamp;
        hints.Add(share, frame, digest);
        Require(hints.ObservationStamp == before, "repeated packets do not start new account checks");
        hints.Add(share, frame, other);
        Require(hints.ObservationStamp != before && hints.Resolve().AddressCount == 0,
            "contradictory account retracts a previously published match");

        var bad = new AccountHints();
        bad.Add(share, frame, other);
        bad.Add(radar, fdee[..^1], digest);
        var anonymous = SHA256.HashData("0"u8);
        anonymous.AsSpan(0, 2).CopyTo(fdee.AsSpan(5));
        bad.Add(radar, fdee, anonymous);
        Require(bad.Resolve().AddressCount == 0,
            "wrong seventh byte, short packet or anonymous");
        var mismatch = new AccountHints();
        companion[4] ^= 1;
        mismatch.Add(share, frame, digest);
        mismatch.Add(share, companion, digest);
        Require(mismatch.Resolve().AddressCount == 0, "conflicting device hints");

        // Non-destructive streaming snapshots & cryptographic session helpers.
        var streaming = new AccountHints();
        streaming.Add(radar, [0xee, 0xfd, 6, 5, 0xa9, ..digest[..2], 0, 0, 0x10, 0, 0, 0, 14, ..device], digest);
        var mid = streaming.Resolve();
        Require(mid.AddressCount == 1 && mid.ReportCount == 1, "mid-scan snapshot");
        streaming.Add(share, [0x2f, 3, 0, 3, ..device, 0], digest);
        streaming.Add(share, frame, digest);
        var after = streaming.Resolve();
        Require(after.AddressCount == 2 && after.ReportCount == 2, "final snapshot after mid-scan");
        using (var validSession = new AccountSession(digest))
        {
            Require(validSession.IsValidNonAnonymous, "valid session");
            Require(validSession.MatchesAccountHashHex(Convert.ToHexString(digest).ToLowerInvariant()), "matching hex");
            Require(!validSession.MatchesAccountHashHex(Convert.ToHexString(other)), "wrong hex");
            Require(!validSession.MatchesAccountHashHex(Convert.ToHexString(anonymous)), "anonymous hex");
            Require(!validSession.MatchesAccountHashHex("not-hex"), "invalid hex");
            var tag1 = validSession.ComputeTrustTag("ctx"u8);
            var tag2 = HMACSHA256.HashData(digest, "ctx"u8);
            Require(CryptographicOperations.FixedTimeEquals(tag1, tag2), "trust tag");
        }
        using (var anonSession = new AccountSession(anonymous))
            Require(!anonSession.IsValidNonAnonymous && !anonSession.MatchesAccountHashHex(Convert.ToHexString(anonymous)), "reject anonymous session");

        var clock = new CheckClock();
        var recent = new AccountHints(clock);
        recent.Add(share, [0x2f, 3, 0, 3, ..device, 0], digest);
        recent.Add(share, frame, digest);
        Require(recent.Resolve().Linkable.Contains(share), "current phone evidence");
        clock.Now = 31;
        Require(recent.Resolve().AddressCount == 0, "expire stale passive observations");
        recent.Add(share, frame, digest);
        Require(!recent.Resolve().Linkable.Contains(share), "do not join evidence across transfers");

        // Incoming approval requires a fresh match for this paired, linked endpoint.
        byte[] containerTag = PhoneLink.ContainerTag(digest, 3, id);
        var singlePaired = new (ulong, Guid)[] { (3, id) };
        Require(IncomingTrustVerifier.IsCurrentLink(digest, singlePaired, containerTag) &&
            !IncomingTrustVerifier.IsCurrentLink(other, singlePaired, containerTag) &&
            !IncomingTrustVerifier.IsCurrentLink(digest, [(3, id), (4, Guid.NewGuid())], containerTag) &&
            !IncomingTrustVerifier.IsCurrentLink(digest, singlePaired, null) &&
            !IncomingTrustVerifier.IsCurrentLink(digest, [(3, Guid.NewGuid())], containerTag),
            "stale links must not be shown as current");
        var live = new NearbyAccountState(clock);
        using var local = new AccountSession(digest);
        using var different = new AccountSession(other);
        Require(live.Observe(share, frame) && !live.Observe(share, frame), "one check per approach, even before login");
        live.Update(local);
        Require(live.ForOffer(local)?.AddressCount == 0, "ignore sightings before login");
        live.Observe(share, frame);
        live.Update(local);
        live.Observe(share, [0x2f, 3, 0, 3, ..device, 0]);
        var current = live.ForOffer(local)!;
        Require(current.CanAssociate(share.Address, share.Type) && live.ForOffer(different) == null,
            "only the currently signed-in session can use observations");
        AccountScan.MarkLinked(current, singlePaired, [(1, Guid.NewGuid())], digest, tag, containerTag);
        Require(!current.IsLinked(1, share.Type), "unrelated Windows pairing cannot preselect a phone");
        AccountScan.MarkLinked(current, singlePaired, [(1, id), (1, Guid.NewGuid())], digest, tag, containerTag);
        Require(!current.IsLinked(1, share.Type), "two containers for the same address are ambiguous");
        AccountScan.MarkLinked(current, singlePaired, [(1, id)], digest, tag, containerTag);
        Require(current.IsLinked(1, share.Type), "paired, observed and explicitly linked phone");
        clock.Now += 31;
        Require(live.Observe(share, frame) && !live.ForOffer(local)!.CanAssociate(1, share.Type), "new approach, no stale device");
        live.Update(different);
        live.Update(local);
        Require(live.ForOffer(local)?.AddressCount == 0, "switching accounts clears evidence");
        live.Update(null);
        Require(live.ForOffer(local) == null, "lock or logout disables automatic approval");
        clock.Now += 120;
        Require(live.Observe(share, frame), "retry after login service becomes available");
        live.Dispose();
        var separate = new AccountMatches();
        var second = new Endpoint(8, BluetoothAddressType.Random);
        separate.Observed.Add(second);
        separate.Linkable.Add(second);
        separate.Devices[share] = matches.Devices[share];
        separate.Devices[second] = matches.Devices[share] + 1;
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 8, BluetoothAddressType.Random, id,
            true, singlePaired, tag, containerTag, separate).Trusted, "same account with different phone still requires approval");
        Require(IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 1, BluetoothAddressType.Random, id, true, singlePaired, tag, containerTag, matches).Trusted,
            "trusted via broadcast + container");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 1, BluetoothAddressType.Random, id, true, singlePaired, tag, containerTag, null).Trusted,
            "pairing is not proof of a current same-account phone");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 1, BluetoothAddressType.Random, id, false, singlePaired, tag, containerTag, matches).Trusted,
            "broadcast hints without a paired endpoint must never allow auto-accept");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(false, digest, 99, BluetoothAddressType.Random, id, true, singlePaired, tag, containerTag, null).Trusted,
            "reject when HMS session invalid");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, other, 99, BluetoothAddressType.Random, id, true, singlePaired, tag, containerTag, null).Trusted,
            "reject when account digest changed");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 99, BluetoothAddressType.Random, Guid.NewGuid(), true, singlePaired, tag, containerTag, null).Trusted,
            "reject when container mismatches");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 99, BluetoothAddressType.Random, id, false, singlePaired, tag, containerTag, null).Trusted,
            "reject unpaired device without broadcast match");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 99, BluetoothAddressType.Random, id, true, [(3, id), (4, Guid.NewGuid())], tag, containerTag, null).Trusted,
            "reject ambiguous multiple paired phones");
        Require(!IncomingTrustVerifier.EvaluateIncomingTrust(true, digest, 99, BluetoothAddressType.Random, id, true, singlePaired, null, null, null).Trusted,
            "reject when unlinked");

        Console.WriteLine("HMS discovery checks passed.");
        return 0;
    }
}
