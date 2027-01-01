using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CleanShare.Common;
using CleanShare.DFile;
using CleanShare.Dtcp;
using CleanShare.Nearby;
using CleanShare.Pipeline;
using CleanShare.SimpleFile;

namespace CleanShare.Tests;

public static class Program
{
    private static readonly TimeSpan PerTestTimeout = TimeSpan.FromSeconds(10);

    public static async Task<int> Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("=== CleanShare Clean-Room Protocol Verification Suite (.NET 10 / 127.0.0.1) ===");

        (string Name, Func<CancellationToken, Task> Body)[] tests =
        [
            ("01. Nearby BLE 0xFE35 Dual-Segment Codec & Input Validation", TestNearbyBleFe35CodecAsync),
            ("02. Nearby Proximity State Machine Lifecycle & Loopback Guards", TestNearbyProximityStateMachineAsync),
            ("03. Nearby Recursive TLV Codec (Kinds 1..5 & All Tags 0x0301..0x1501)", TestNearbyRecursiveTlvCodecAsync),
            ("04. Nearby HKDF-SHA256 / AES (CBC,CFB,CTR) / HMAC Tamper & 0x1500/0x1501 Rotation", TestNearbyCryptoAndRotationAsync),
            ("05. DTCP v800 Handshake, Preview WriteUtf, Confirm & DFile Port Bootstrap", TestDtcpConfirmFlowV800Async),
            ("06. DTCP Version Downgrade Negotiation (v800 <-> v600)", TestDtcpVersionDowngradeAsync),
            ("07. DTCP Reject Handshake (reject -> rejectOK) & Disk Space Guard", TestDtcpRejectAndSpaceCheckAsync),
            ("08. DTCP Bidirectional Cancel (Client & Server cancel -> cancelOK -> cancelACK)", TestDtcpBidirectionalCancelAsync),
            ("09. DFile 8B Header & All Frame Types (0x01..0x0E) + SETTING & Path Guards", TestDFileAllFrameCodecsAsync),
            ("10. DFile TCP Multi-File (Empty, Unicode, Binary, BackPressure) + SHA-256", TestDFileTcpMultiFileAsync),
            ("11. DFile UDP Multi-File + Injected Packet Drop & FILE_DATA_ACK Retransmit", TestDFileUdpLossyRetransmitAsync),
            ("12. SimpleFile TCP Multi-File + Empty File + Version Clamping + SHA-256", TestSimpleFileTcpMultiFileAsync),
            ("13. SimpleFile Wrong Challenge FixedTimeEquals & Wire Traversal Rejection", TestSimpleFileSecurityRejectionsAsync),
            ("14. Pipeline Coordinator End-to-End (Nearby + DTCP + DFile TCP & Lossy UDP)", TestPipelineEndToEndAsync),
            ("15. PathSafetyValidator Exhaustive Traversal & Injection Guards", TestPathSafetyValidatorAsync),
            ("16. Pipeline Coordinator Reject & Cancel Decision Branches", TestPipelineRejectAndCancelAsync),
        ];

        string tempRoot = Path.Combine(Path.GetTempPath(), $"CleanShareTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        int passed = 0;
        int failed = 0;
        Stopwatch suiteSw = Stopwatch.StartNew();

        try
        {
            foreach ((string name, Func<CancellationToken, Task> body) in tests)
            {
                using CancellationTokenSource cts = new(PerTestTimeout);
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    await body(cts.Token).ConfigureAwait(false);
                    sw.Stop();
                    passed++;
                    Console.WriteLine($"[PASS] {name} ({sw.ElapsedMilliseconds} ms)");
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    failed++;
                    Console.WriteLine($"[FAIL] {name} ({sw.ElapsedMilliseconds} ms)");
                    Console.WriteLine($"       {ex.GetType().Name}: {ex.Message}");
                }
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }
        }

        suiteSw.Stop();
        Console.WriteLine($"=== Summary: {passed}/{tests.Length} passed, {failed} failed in {suiteSw.ElapsedMilliseconds} ms ===");
        return failed == 0 ? 0 : 1;
    }

    private static Task TestNearbyBleFe35CodecAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        AssertEqual((ushort)0xFE35, BleFe35Constants.ServiceUuid16, "ServiceUuid16");
        AssertEqual(Guid.Parse("0000FE35-0000-1000-8000-00805F9B34FB"), BleFe35Constants.ServiceUuid128, "ServiceUuid128");
        AssertEqual(Guid.Parse("00002A00-0000-1000-8000-00805F9B34FB"), BleFe35Constants.GattDeviceNameUuid, "GattDeviceNameUuid");
        AssertEqual(Guid.Parse("00002A01-0000-1000-8000-00805F9B34FB"), BleFe35Constants.GattAppearanceUuid, "GattAppearanceUuid");

        byte[] mac = BleSegmentA.ParseMacAddress("02:00:00:00:00:01");
        BleSegmentA segA = new(mac, "NODE0001", BleFe35Constants.StandardP2pChannelMode, flags: 0x07);
        AssertEqual("02:00:00:00:00:01", segA.FormatVirtualHardwareId(), "Formatted synthetic MAC");

        byte[] segABytes = segA.Encode();
        BleSegmentA decodedA = BleSegmentA.Decode(segABytes);
        AssertEqual((byte)0x07, decodedA.Flags, "SegmentA.Flags");
        AssertEqual((byte)2, decodedA.ChannelMode, "SegmentA.ChannelMode");
        AssertEqual("NODE0001", decodedA.ShortEndpointId, "SegmentA.ShortEndpointId");
        AssertTrue(decodedA.VirtualHardwareId.SequenceEqual(mac), "SegmentA.VirtualHardwareId");

        byte[] extPayload = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        BleSegmentB segB = new(extPayload, protocolGeneration: 2);
        BleDualSegmentAdvertisement dual = new(segA, segB);
        BleDualSegmentAdvertisement decodedDual = BleDualSegmentAdvertisement.Decode(dual.Encode());

        AssertEqual("NODE0001", decodedDual.SegmentA.ShortEndpointId, "Dual.SegmentA.ShortEndpointId");
        AssertEqual((byte)2, decodedDual.SegmentB.ProtocolGeneration, "Dual.SegmentB.ProtocolGeneration");
        AssertTrue(decodedDual.SegmentB.EncryptedPayload.Span.SequenceEqual(extPayload), "Dual.SegmentB.Payload");

        AssertThrows<ArgumentException>(() => _ = new BleSegmentA([0x02, 0x00, 0x01], "NODE0001"));
        AssertThrows<ArgumentOutOfRangeException>(() => _ = new BleSegmentA(mac, "NODE0001", channelMode: 3));
        AssertThrows<ArgumentException>(() => _ = new BleSegmentA(mac, "SHORT"));
        AssertThrows<ArgumentException>(() => _ = new BleSegmentA(mac, "非ASCII12"));

        byte[] corruptedUuid = segABytes.ToArray();
        corruptedUuid[0] = 0xFE;
        corruptedUuid[1] = 0x36;
        AssertThrows<InvalidDataException>(() => _ = BleSegmentA.Decode(corruptedUuid));

        return Task.CompletedTask;
    }

    private static Task TestNearbyProximityStateMachineAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        ProximityStateMachine sm = new();
        AssertEqual(ProximityState.Idle, sm.State, "Initial state");

        BleSegmentA localA = new(BleSegmentA.ParseMacAddress("02:00:00:00:00:01"), "LOCL0001");
        BleSegmentA peerA = new(BleSegmentA.ParseMacAddress("02:00:00:00:00:01"), "PEER0001");

        // Illegal jump before Enable
        AssertThrows<InvalidOperationException>(() => sm.OnPeerDiscovered(peerA));

        sm.Enable(localA);
        AssertEqual(ProximityState.Enabled, sm.State, "State after Enable");

        sm.OnPeerDiscovered(peerA);
        AssertEqual(ProximityState.Discovered, sm.State, "State after OnPeerDiscovered");

        NearbySessionContext session = NearbySessionContext.DeriveFromSharedSecret(
            "synthetic-secret-ikm"u8,
            new byte[32],
            "test-info"u8);

        byte[] token = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] bootstrapPacket = sm.BeginP2pNegotiation(session,
        [
            TlvNode.FromUtf8(NearbyTlvTag.LinkEndpointHost, "127.0.0.1"),
            TlvNode.FromInt32(NearbyTlvTag.ControlPort, 40001),
            TlvNode.FromInt32(NearbyTlvTag.DataPort, 40002),
            TlvNode.FromInt32(NearbyTlvTag.LinkRole, 1),
            TlvNode.FromBytes(NearbyTlvTag.SessionTokenShort, token),
        ]);
        AssertEqual(ProximityState.P2pNegotiating, sm.State, "State after BeginP2pNegotiation");

        // Non-loopback must be rejected
        AssertThrows<InvalidOperationException>(() => sm.CompleteConnection("non-loopback.invalid", 40001, 40002));

        NegotiatedP2pLink link = sm.CompleteConnectionFromTlv(session, bootstrapPacket);
        AssertEqual(ProximityState.Connected, sm.State, "State after CompleteConnectionFromTlv");
        AssertEqual("127.0.0.1", link.EndpointHost, "Link.EndpointHost");
        AssertEqual(40001, link.ControlPort, "Link.ControlPort");
        AssertEqual(40002, link.DataPort, "Link.DataPort");
        AssertTrue(link.SessionTokenShort.SequenceEqual(token), "Link.SessionTokenShort");

        sm.Reset();
        AssertEqual(ProximityState.Idle, sm.State, "State after Reset");
        return Task.CompletedTask;
    }

    private static Task TestNearbyRecursiveTlvCodecAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        byte[] token8 = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        byte[] nonce8 = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
        byte[] digest32 = Enumerable.Range(0, 32).Select(static i => (byte)i).ToArray();
        byte[] salt32 = Enumerable.Range(32, 32).Select(static i => (byte)i).ToArray();
        byte[] macTag32 = Enumerable.Range(64, 32).Select(static i => (byte)i).ToArray();
        byte[] key16 = Enumerable.Range(100, 16).Select(static i => (byte)i).ToArray();
        byte[] iv16 = Enumerable.Range(120, 16).Select(static i => (byte)i).ToArray();
        byte[] hotspotBlob = [0x01, 0x02, 0x03, 0x04, 0x05];

        // Cover all 5 ValueKinds (Int64=1, Int32=2, Int16=3, Bytes=4, Container=5) and all 17 standard tags (0x0301..0x1501)
        TlvNode innerSecurityContainer = TlvNode.FromContainer(0x00A2,
        [
            TlvNode.FromBytes(NearbyTlvTag.AuthNonce, nonce8),
            TlvNode.FromBytes(NearbyTlvTag.AuthDigest, digest32),
            TlvNode.FromInt32(NearbyTlvTag.WrappedCredentialMeta, 1),
            TlvNode.FromBytes(NearbyTlvTag.PeerSalt, salt32),
            TlvNode.FromBytes(NearbyTlvTag.EncryptedHotspotBlob, hotspotBlob),
            TlvNode.FromBytes(NearbyTlvTag.MacTag, macTag32),
            TlvNode.FromBytes(NearbyTlvTag.SessionKey, key16),
            TlvNode.FromBytes(NearbyTlvTag.SessionIv, iv16),
        ]);

        TlvNode rootContainer = TlvNode.FromContainer(0x00A1,
        [
            TlvNode.FromInt64(0x0011, -987654321012345L),
            TlvNode.FromInt16(0x0012, 32123),
            TlvNode.FromUtf8(NearbyTlvTag.DeviceIdSummary, "CleanNode-Alpha"),
            TlvNode.FromInt32(NearbyTlvTag.ChannelCapability, 0x03),
            TlvNode.FromInt32(NearbyTlvTag.ControlPort, 51000),
            TlvNode.FromInt32(NearbyTlvTag.DataPort, 51001),
            TlvNode.FromInt32(NearbyTlvTag.LinkRole, 1),
            TlvNode.FromUtf8(NearbyTlvTag.LinkEndpointHost, "127.0.0.1"),
            TlvNode.FromInt32(NearbyTlvTag.FrequencyChannel, 0),
            TlvNode.FromInt32(NearbyTlvTag.TransportProtocolVer, 2),
            TlvNode.FromBytes(NearbyTlvTag.SessionTokenShort, token8),
            innerSecurityContainer,
        ]);

        byte[] encoded = TlvCodec.Encode(rootContainer);
        TlvNode decoded = TlvCodec.DecodeSingle(encoded, validateStandardTags: true);

        AssertEqual(-987654321012345L, decoded.FindFirst(0x0011)!.AsInt64(), "Kind 1 Int64");
        AssertEqual((short)32123, decoded.FindFirst(0x0012)!.AsInt16(), "Kind 3 Int16");
        AssertEqual("CleanNode-Alpha", decoded.FindFirst(NearbyTlvTag.DeviceIdSummary)!.AsUtf8(), "0x0301");
        AssertEqual(0x03, decoded.FindFirst(NearbyTlvTag.ChannelCapability)!.AsInt32(), "0x0305");
        AssertEqual(51000, decoded.FindFirst(NearbyTlvTag.ControlPort)!.AsInt32(), "0x0306");
        AssertEqual(51001, decoded.FindFirst(NearbyTlvTag.DataPort)!.AsInt32(), "0x0307");
        AssertEqual(1, decoded.FindFirst(NearbyTlvTag.LinkRole)!.AsInt32(), "0x0F00");
        AssertEqual("127.0.0.1", decoded.FindFirst(NearbyTlvTag.LinkEndpointHost)!.AsUtf8(), "0x0F04");
        AssertEqual(0, decoded.FindFirst(NearbyTlvTag.FrequencyChannel)!.AsInt32(), "0x0F05");
        AssertEqual(2, decoded.FindFirst(NearbyTlvTag.TransportProtocolVer)!.AsInt32(), "0x0F06");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.SessionTokenShort)!.AsBytes().SequenceEqual(token8), "0x0F07");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.AuthNonce)!.AsBytes().SequenceEqual(nonce8), "0x1100");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.AuthDigest)!.AsBytes().SequenceEqual(digest32), "0x1101");
        AssertEqual(1, decoded.FindFirst(NearbyTlvTag.WrappedCredentialMeta)!.AsInt32(), "0x1300");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.PeerSalt)!.AsBytes().SequenceEqual(salt32), "0x1301");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.EncryptedHotspotBlob)!.AsBytes().SequenceEqual(hotspotBlob), "0x1302");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.MacTag)!.AsBytes().SequenceEqual(macTag32), "0x1303");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.SessionKey)!.AsBytes().SequenceEqual(key16), "0x1500");
        AssertTrue(decoded.FindFirst(NearbyTlvTag.SessionIv)!.AsBytes().SequenceEqual(iv16), "0x1501");

        // Invalid SessionKey length (15 bytes instead of 16) must fail standard validation
        byte[] badKeyTlv = TlvCodec.Encode(TlvNode.FromBytes(NearbyTlvTag.SessionKey, new byte[15]));
        AssertThrows<InvalidDataException>(() => _ = TlvCodec.DecodeSingle(badKeyTlv, validateStandardTags: true));

        // Truncated wire bytes must fail
        AssertThrows<InvalidDataException>(() => _ = TlvCodec.DecodeSequence(encoded.AsSpan(0, encoded.Length - 3)));

        return Task.CompletedTask;
    }

    private static Task TestNearbyCryptoAndRotationAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        // RFC 5869 Test Case 1 synthetic IKM / Salt / Info vector
        byte[] ikm = Enumerable.Repeat((byte)0x0B, 22).ToArray();
        byte[] salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C];
        byte[] info = [0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9];

        NearbySessionContext alice = NearbySessionContext.DeriveFromSharedSecret(ikm, salt, info);
        NearbySessionContext bob = NearbySessionContext.DeriveFromSharedSecret(ikm, salt, info);

        // Verify exact RFC 5869 Test Case 1 first 32 OKM bytes split into 16B SessionKey + 16B SessionIv
        (byte[] exportedKey, byte[] exportedIv) = alice.ExportCurrentMaterial();
        AssertEqual("3CB25F25FAACD57A90434F64D0362F2A", Convert.ToHexString(exportedKey), "RFC 5869 SessionKey");
        AssertEqual("2D2D0A90CF1A5A4C5DB02D56ECC4C5BF", Convert.ToHexString(exportedIv), "RFC 5869 SessionIv");

        byte[] samplePayload = Encoding.UTF8.GetBytes("Control-Frame-Payload-With-Unicode-校验数据-1234567890");

        foreach (NearbyCipherMode mode in new[] { NearbyCipherMode.AesCbc, NearbyCipherMode.AesCfb, NearbyCipherMode.AesCtr })
        {
            byte[] protectedPacket = alice.ProtectControlPayload(samplePayload, mode);
            byte[] opened = bob.UnprotectControlPayload(protectedPacket);
            AssertTrue(opened.SequenceEqual(samplePayload), $"Roundtrip failed for mode {mode}");

            // Tamper ciphertext byte
            byte[] tamperedCipher = protectedPacket.ToArray();
            tamperedCipher[8] ^= 0x01;
            AssertThrows<CryptographicException>(() => _ = bob.UnprotectControlPayload(tamperedCipher));

            // Tamper HMAC-SHA256 tag byte
            byte[] tamperedMac = protectedPacket.ToArray();
            tamperedMac[^1] ^= 0x80;
            AssertThrows<CryptographicException>(() => _ = bob.UnprotectControlPayload(tamperedMac));
        }

        // Atomic 0x1500 + 0x1501 session key/IV rotation
        byte[] nextKey = RandomNumberGenerator.GetBytes(16);
        byte[] nextIv = RandomNumberGenerator.GetBytes(16);
        IReadOnlyList<TlvNode> rotationTlvs = NearbySessionContext.CreateKeyRotationTlvs(nextKey, nextIv);
        byte[] rotationPacket = alice.ProtectTlvNodes([TlvNode.FromContainer(0x0500, rotationTlvs)]);
        alice.RotateSessionKeyAndIv(nextKey, nextIv);

        _ = bob.UnprotectTlvNodes(rotationPacket, autoRotateSessionMaterial: true);
        AssertEqual(1, alice.KeyRotationGeneration, "Alice KeyRotationGeneration");
        AssertEqual(1, bob.KeyRotationGeneration, "Bob KeyRotationGeneration");

        byte[] postRotateEncrypted = alice.ProtectControlPayload("After-Rotation"u8, NearbyCipherMode.AesCtr);
        byte[] postRotateDecrypted = bob.UnprotectControlPayload(postRotateEncrypted);
        AssertEqual("After-Rotation", Encoding.UTF8.GetString(postRotateDecrypted), "Post-rotation decrypt");

        // Incomplete key rotation (missing 0x1501) must fail without mutating generation
        AssertThrows<InvalidDataException>(() =>
            bob.TryApplyKeyRotationFromTlvs([TlvNode.FromBytes(NearbyTlvTag.SessionKey, nextKey)]));
        AssertEqual(1, bob.KeyRotationGeneration, "Generation unchanged after incomplete TLV");

        return Task.CompletedTask;
    }

    private static async Task TestDtcpConfirmFlowV800Async(CancellationToken ct)
    {
        await using DtcpServer server = new(DtcpProtocolConstants.Version800Number);
        server.DFileServerStarter = (_, _) => Task.FromResult((54321, Task.CompletedTask));

        DtcpPreviewItem[] items =
        [
            new("report.pdf", "application/pdf", "Quarterly report", 4096, "doc"),
            new("photo.png", "image/png", "Test image", 8192, "img"),
        ];

        Task<DtcpSessionResult> serverTask = server.AcceptAndRunSessionAsync(ct);

        DtcpClient client = new(DtcpProtocolConstants.Version800Number);
        DtcpSessionResult clientRes = await client.RunSessionAsync(
            server.CommandPort,
            server.PreviewPort,
            sessionId: "SESS-800-OK",
            previewItems: items,
            transferDelegate: async (ctx, innerCt) =>
            {
                AssertEqual(54321, ctx.DFileServerPort, "Negotiated DFile port");
                await ctx.ReportPercentAsync(25, innerCt).ConfigureAwait(false);
                await ctx.ReportPercentAsync(100, innerCt).ConfigureAwait(false);
                await ctx.NotifyBatchFinishAsync(innerCt).ConfigureAwait(false);
            },
            cancellationToken: ct).ConfigureAwait(false);

        DtcpSessionResult serverRes = await serverTask.ConfigureAwait(false);

        AssertEqual(DtcpSessionState.Completed, clientRes.FinalState, "Client FinalState");
        AssertEqual(DtcpSessionState.Completed, serverRes.FinalState, "Server FinalState");
        AssertEqual(800, clientRes.NegotiatedVersion, "NegotiatedVersion");
        AssertEqual(2, serverRes.PreviewItems.Count, "PreviewItems.Count");
        AssertTrue(server.DfileFinishNotified, "Server observed DfileFinishOk");
        AssertEqual(2, serverRes.ReportedPercentages.Count, "Progress count");
        AssertEqual(25, serverRes.ReportedPercentages[0], "First progress");
        AssertEqual(100, serverRes.ReportedPercentages[1], "Final progress");
    }

    private static async Task TestDtcpVersionDowngradeAsync(CancellationToken ct)
    {
        // Case A: Client 800, Server 600 -> 600
        await using (DtcpServer server600 = new(DtcpProtocolConstants.Version600Number))
        {
            server600.DFileServerStarter = (_, _) => Task.FromResult((50010, Task.CompletedTask));
            Task<DtcpSessionResult> srvTask = server600.AcceptAndRunSessionAsync(ct);

            DtcpClient client800 = new(DtcpProtocolConstants.Version800Number);
            DtcpSessionResult cliRes = await client800.RunSessionAsync(
                server600.CommandPort,
                server600.PreviewPort,
                "DOWNGRADE-A",
                [new DtcpPreviewItem("a.txt", "text/plain", "desc", 10, "t")],
                cancellationToken: ct).ConfigureAwait(false);

            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(600, cliRes.NegotiatedVersion, "Client negotiated 600");
            AssertEqual(600, srvRes.NegotiatedVersion, "Server negotiated 600");
        }

        // Case B: Client 600, Server 800 -> 600
        await using (DtcpServer server800 = new(DtcpProtocolConstants.Version800Number))
        {
            server800.DFileServerStarter = (_, _) => Task.FromResult((50011, Task.CompletedTask));
            Task<DtcpSessionResult> srvTask = server800.AcceptAndRunSessionAsync(ct);

            DtcpClient client600 = new(DtcpProtocolConstants.Version600Number);
            DtcpSessionResult cliRes = await client600.RunSessionAsync(
                server800.CommandPort,
                server800.PreviewPort,
                "DOWNGRADE-B",
                [new DtcpPreviewItem("b.txt", "text/plain", "desc", 10, "t")],
                cancellationToken: ct).ConfigureAwait(false);

            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(600, cliRes.NegotiatedVersion, "Client negotiated 600");
            AssertEqual(600, srvRes.NegotiatedVersion, "Server negotiated 600");
        }
    }

    private static async Task TestDtcpRejectAndSpaceCheckAsync(CancellationToken ct)
    {
        // 1. User Reject -> rejectOK
        await using (DtcpServer rejectServer = new())
        {
            rejectServer.AuthorizationHandler = (_, _) => Task.FromResult(DtcpAuthorizationDecision.Reject);
            Task<DtcpSessionResult> srvTask = rejectServer.AcceptAndRunSessionAsync(ct);

            DtcpClient client = new();
            DtcpSessionResult cliRes = await client.RunSessionAsync(
                rejectServer.CommandPort,
                rejectServer.PreviewPort,
                "SESS-REJECT",
                [new DtcpPreviewItem("movie.bin", "application/octet-stream", "desc", 1024, "x")],
                cancellationToken: ct).ConfigureAwait(false);

            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(DtcpSessionState.Rejected, cliRes.FinalState, "Client Rejected");
            AssertEqual(DtcpSessionState.Rejected, srvRes.FinalState, "Server Rejected");
        }

        // 2. Insufficient Disk Space
        await using (DtcpServer lowSpaceServer = new())
        {
            lowSpaceServer.AvailableSpaceBytes = 500;
            Task<DtcpSessionResult> srvTask = lowSpaceServer.AcceptAndRunSessionAsync(ct);

            DtcpClient client = new();
            DtcpSessionResult cliRes = await client.RunSessionAsync(
                lowSpaceServer.CommandPort,
                lowSpaceServer.PreviewPort,
                "SESS-NOSPACE",
                [new DtcpPreviewItem("huge.bin", "application/octet-stream", "desc", 2048, "x")],
                cancellationToken: ct).ConfigureAwait(false);

            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(DtcpSessionState.InsufficientSpace, cliRes.FinalState, "Client InsufficientSpace");
            AssertEqual(DtcpSessionState.InsufficientSpace, srvRes.FinalState, "Server InsufficientSpace");
        }
    }

    private static async Task TestDtcpBidirectionalCancelAsync(CancellationToken ct)
    {
        // Branch A: Client initiates cancel mid-transfer (cancel -> cancelOK -> cancelACK)
        await using (DtcpServer server = new())
        {
            TaskCompletionSource transferStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            server.DFileServerStarter = (_, transferCt) =>
            {
                Task simulatedTransfer = Task.Run(async () =>
                {
                    transferStarted.TrySetResult();
                    await Task.Delay(Timeout.Infinite, transferCt).ConfigureAwait(false);
                }, transferCt);
                return Task.FromResult((55100, simulatedTransfer));
            };

            Task<DtcpSessionResult> srvTask = server.AcceptAndRunSessionAsync(ct);
            DtcpClient client = new();
            DtcpSessionResult cliRes = await client.RunSessionAsync(
                server.CommandPort,
                server.PreviewPort,
                "CANCEL-FROM-CLIENT",
                [new DtcpPreviewItem("part.bin", "application/octet-stream", "desc", 4096, "x")],
                transferDelegate: async (ctx, innerCt) =>
                {
                    await transferStarted.Task.WaitAsync(ct).ConfigureAwait(false);
                    await ctx.ReportPercentAsync(15, innerCt).ConfigureAwait(false);
                    await ctx.RequestCancelAsync(ct).ConfigureAwait(false);
                },
                cancellationToken: ct).ConfigureAwait(false);

            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(DtcpSessionState.Cancelled, cliRes.FinalState, "Client-initiated cancel: Client state");
            AssertEqual(DtcpSessionState.Cancelled, srvRes.FinalState, "Client-initiated cancel: Server state");
        }

        // Branch B: Server initiates cancel mid-transfer (cancel -> cancelOK -> cancelACK)
        await using (DtcpServer server = new())
        {
            TaskCompletionSource clientEnteredTransfer = new(TaskCreationOptions.RunContinuationsAsynchronously);
            server.DFileServerStarter = (_, transferCt) =>
            {
                Task simulatedTransfer = Task.Delay(Timeout.Infinite, transferCt);
                return Task.FromResult((55101, simulatedTransfer));
            };

            Task<DtcpSessionResult> srvTask = server.AcceptAndRunSessionAsync(ct);
            DtcpClient client = new();
            Task<DtcpSessionResult> cliTask = client.RunSessionAsync(
                server.CommandPort,
                server.PreviewPort,
                "CANCEL-FROM-SERVER",
                [new DtcpPreviewItem("part2.bin", "application/octet-stream", "desc", 4096, "x")],
                transferDelegate: async (_, innerCt) =>
                {
                    clientEnteredTransfer.TrySetResult();
                    await Task.Delay(Timeout.Infinite, innerCt).ConfigureAwait(false);
                },
                cancellationToken: ct);

            await clientEnteredTransfer.Task.WaitAsync(ct).ConfigureAwait(false);
            await server.InitiateServerCancelAsync(ct).ConfigureAwait(false);

            DtcpSessionResult cliRes = await cliTask.ConfigureAwait(false);
            DtcpSessionResult srvRes = await srvTask.ConfigureAwait(false);
            AssertEqual(DtcpSessionState.Cancelled, cliRes.FinalState, "Server-initiated cancel: Client state");
            AssertEqual(DtcpSessionState.Cancelled, srvRes.FinalState, "Server-initiated cancel: Server state");
        }
    }

    private static Task TestDFileAllFrameCodecsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        // 0x08 SETTING_FRAME (32-byte standard + 4-byte legacy + non-zero SessionId/TransId rejection)
        byte[] settingBytes = DFileFrameCodec.EncodeSettingFrame(
            new DFileSettingPayload(DFileConnectionType.WlanUdp, 1400, 2, 1, 3, 1360, 0xAABBCCDD));
        AssertEqual(32, settingBytes.Length, "SETTING_FRAME wire length");
        DFileSettingPayload decodedSetting = DFileFrameCodec.DecodeSettingFrame(settingBytes);
        AssertEqual(DFileConnectionType.WlanUdp, decodedSetting.ConnType, "ConnType");
        AssertEqual((ushort)1400, decodedSetting.Mtu, "MTU");
        AssertEqual(1360u, decodedSetting.DataFrameSize, "DataFrameSize");
        AssertEqual(0xAABBCCDDu, decodedSetting.CapsCheck, "CapsCheck");

        // Legacy 4-byte SETTING_FRAME
        byte[] legacySetting = new byte[12];
        new DFileFrameHeader(DFileFrameType.Setting, 0, 0, 0, 4).WriteTo(legacySetting);
        BinaryPrimitives.WriteUInt32BigEndian(legacySetting.AsSpan(8, 4), 1u);
        AssertEqual(1u, DFileFrameCodec.DecodeSettingFrame(legacySetting).DFileVersion, "Legacy 4B SETTING_FRAME");

        // Non-zero SessionId on SETTING_FRAME must fail
        byte[] illegalSetting = settingBytes.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(illegalSetting.AsSpan(2, 2), 1);
        AssertThrows<InvalidDataException>(() => _ = DFileFrameHeader.ReadFrom(illegalSetting));

        // 0x01 FILE_HEADER_FRAME & path-traversal rejection
        byte[] fileHdr = DFileFrameCodec.EncodeFileHeaderFrame(2, 1,
        [
            new DFileHeaderEntry(1, 0, "empty.txt"),
            new DFileHeaderEntry(2, 99999, "sub/测试文件.bin"),
        ]);
        (_, IReadOnlyList<DFileHeaderEntry> hdrEntries) = DFileFrameCodec.DecodeFileHeaderFrame(fileHdr);
        AssertEqual(2, hdrEntries.Count, "Header entries count");
        AssertEqual("sub/测试文件.bin", hdrEntries[1].FileName, "UTF-8 relative filename");

        AssertThrows<InvalidDataException>(() =>
            _ = DFileFrameCodec.EncodeFileHeaderFrame(2, 1, [new DFileHeaderEntry(1, 10, "../escape.bin")]));

        // Craft raw malicious FILE_HEADER_FRAME on wire to verify decoder rejects traversal too
        byte[] badName = Encoding.UTF8.GetBytes("..\\escape.txt");
        byte[] rawBadHdr = new byte[8 + 2 + 12 + badName.Length];
        new DFileFrameHeader(DFileFrameType.FileHeader, 0x03, 1, 1, (ushort)(2 + 12 + badName.Length)).WriteTo(rawBadHdr);
        BinaryPrimitives.WriteUInt16BigEndian(rawBadHdr.AsSpan(8, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(rawBadHdr.AsSpan(10, 2), 1);
        BinaryPrimitives.WriteInt64BigEndian(rawBadHdr.AsSpan(12, 8), 4);
        BinaryPrimitives.WriteUInt16BigEndian(rawBadHdr.AsSpan(20, 2), (ushort)badName.Length);
        badName.CopyTo(rawBadHdr.AsSpan(22));
        AssertThrows<InvalidDataException>(() => _ = DFileFrameCodec.DecodeFileHeaderFrame(rawBadHdr));

        // 0x02, 0x03, 0x06, 0x07, 0x0E fileId list frames
        foreach (DFileFrameType listType in new[]
        {
            DFileFrameType.FileHeaderConfirm,
            DFileFrameType.FileTransferReq,
            DFileFrameType.FileTransferDone,
            DFileFrameType.FileTransferDoneAck,
            DFileFrameType.FileIdSucc,
        })
        {
            byte[] encodedIds = DFileFrameCodec.EncodeFileIdListFrame(listType, 3, 1, [1, 2, 5]);
            IReadOnlyList<ushort> decodedIds = DFileFrameCodec.DecodeFileIdListFrame(encodedIds, listType);
            AssertTrue(decodedIds.SequenceEqual(new ushort[] { 1, 2, 5 }), $"FileId list roundtrip for {listType}");
        }

        // 0x04 FILE_DATA_FRAME
        byte[] dataFrame = DFileFrameCodec.EncodeFileDataFrame(DFileDataFlags.FirstChunk, 3, 1, 2, 7, [9, 8, 7, 6]);
        DFileDataFramePayload decodedData = DFileFrameCodec.DecodeFileDataFrame(dataFrame);
        AssertEqual(DFileDataFlags.FirstChunk, decodedData.Flags, "Data Flags");
        AssertEqual((ushort)2, decodedData.FileId, "Data FileId");
        AssertEqual(7u, decodedData.BlockIndex, "Data BlockIndex");
        AssertTrue(decodedData.Data.Span.SequenceEqual(new byte[] { 9, 8, 7, 6 }), "Data bytes");

        // 0x05 FILE_DATA_ACK_FRAME
        byte[] ackFrame = DFileFrameCodec.EncodeFileDataAckFrame(
            3,
            1,
            new DFileDataAckPayload(850, 2, [new DFileMissingBlock(1, 0), new DFileMissingBlock(2, 14)]));
        DFileDataAckPayload decodedAck = DFileFrameCodec.DecodeFileDataAckFrame(ackFrame);
        AssertEqual((ushort)850, decodedAck.RecvFrameRate, "Ack RecvFrameRate");
        AssertEqual(2u, decodedAck.CurRetryCount, "Ack CurRetryCount");
        AssertEqual(2, decodedAck.MissingBlocks.Count, "Ack MissingBlocks.Count");
        AssertEqual(14u, decodedAck.MissingBlocks[1].MissingBlockIndex, "Ack MissingBlocks[1]");

        // 0x09 RST, 0x0A FLOW_CONTROL, 0x0B CONGESTION_CONTROL, 0x0C PEER_DOWN
        foreach (DFileFrameType sigType in new[]
        {
            DFileFrameType.Rst,
            DFileFrameType.FlowControl,
            DFileFrameType.CongestionControl,
            DFileFrameType.PeerDown,
        })
        {
            byte[] sigBytes = DFileFrameCodec.EncodeControlSignalFrame(sigType, 4, 2, 0x12345678);
            (DFileFrameHeader hdr, uint val) = DFileFrameCodec.DecodeControlSignalFrame(sigBytes, sigType);
            AssertEqual(sigType, hdr.FrameType, $"Signal FrameType {sigType}");
            AssertEqual(0x12345678u, val, $"Signal value {sigType}");
        }

        // 0x0D BACK_PRESSURE_FRAME
        byte[] bpBytes = DFileFrameCodec.EncodeBackPressureFrame(4, 2, new DFileBackPressurePayload(1, 80, 15));
        DFileBackPressurePayload decodedBp = DFileFrameCodec.DecodeBackPressureFrame(bpBytes);
        AssertEqual((byte)1, decodedBp.RecvListOverIo, "BackPressure RecvListOverIo");
        AssertEqual((byte)80, decodedBp.RecvBufThreshold, "BackPressure RecvBufThreshold");
        AssertEqual(15u, decodedBp.StopSendPeriodMs, "BackPressure StopSendPeriodMs");

        return Task.CompletedTask;
    }

    private static async Task TestDFileTcpMultiFileAsync(CancellationToken ct)
    {
        using TempWorkspace ws = new();
        string emptyPath = ws.WriteSyntheticFile("empty.bin", 0);
        string unicodePath = ws.WriteUtf8File("中文目录_src/说明文档.txt", "CleanShare TCP 多文件流式校验内容 — 100% BCL!");
        string smallPath = ws.WriteSyntheticFile("small.dat", 600);
        string largePath = ws.WriteSyntheticFile("large_multi_chunk.bin", 92_417);

        DFileSendItem[] sendItems =
        [
            new("empty.bin", emptyPath),
            new("中文目录/说明文档.txt", unicodePath),
            new("small.dat", smallPath),
            new("nested/bin/large_multi_chunk.bin", largePath),
        ];

        await using DFileTcpServer server = new(ws.ReceiveDir, maxDataFrameSize: 8192)
        {
            SimulatedBackPressureOnce = new DFileBackPressurePayload(1, 75, StopSendPeriodMs: 5),
        };

        Task<DFileTransferSummary> serverTask = server.AcceptAndReceiveAsync(ct);

        DFileTcpClient client = new(sessionId: 7, preferredDataFrameSize: 16384);
        List<int> progress = [];
        uint negotiatedChunk = await client.SendFilesAsync(server.Port, sendItems, progress.Add, ct).ConfigureAwait(false);

        DFileTransferSummary summary = await serverTask.ConfigureAwait(false);
        AssertEqual(8192u, negotiatedChunk, "TCP negotiated chunk size");
        AssertEqual(4, summary.ReceivedFiles.Count, "Received file count");
        AssertTrue(progress.Contains(100), "Reported 100% progress");

        VerifySha256Match(emptyPath, Path.Combine(ws.ReceiveDir, "empty.bin"));
        VerifySha256Match(unicodePath, Path.Combine(ws.ReceiveDir, "中文目录", "说明文档.txt"));
        VerifySha256Match(smallPath, Path.Combine(ws.ReceiveDir, "small.dat"));
        VerifySha256Match(largePath, Path.Combine(ws.ReceiveDir, "nested", "bin", "large_multi_chunk.bin"));
    }

    private static async Task TestDFileUdpLossyRetransmitAsync(CancellationToken ct)
    {
        using TempWorkspace ws = new();
        string emptyPath = ws.WriteSyntheticFile("zero.dat", 0);
        string unicodePath = ws.WriteUtf8File("cn.txt", "UDP 丢包选择性重传测试数据块！");
        string multiBlockPath = ws.WriteSyntheticFile("udp_payload.bin", 65_000); // ~48 blocks at 1360B

        DFileSendItem[] sendItems =
        [
            new("zero.dat", emptyPath),
            new("子目录/cn.txt", unicodePath),
            new("udp_payload.bin", multiBlockPath),
        ];

        using DFileUdpServer server = new(ws.ReceiveDir, mtu: 1400, maxDataFrameSize: 1360);
        Task<DFileTransferSummary> serverTask = server.ReceiveSessionAsync(ct);

        HashSet<uint> droppedFirstAttemptBlocks = [0u, 5u, 19u, 33u, 47u];
        DFileUdpClient client = new(sessionId: 9, mtu: 1400, preferredDataFrameSize: 1360)
        {
            OutboundDataDropPredicate = (fileId, blockIndex, attempt) =>
            {
                // Drop 5 blocks (first, middles, last) on attempt 1, and drop block 19 again on attempt 2!
                if (fileId == 3 && attempt == 1 && droppedFirstAttemptBlocks.Contains(blockIndex))
                {
                    return true;
                }

                if (fileId == 3 && attempt == 2 && blockIndex == 19u)
                {
                    return true;
                }

                return false;
            },
        };

        (uint chunkSize, int ackRounds, int retransmitted) =
            await client.SendFilesAsync(server.Port, sendItems, null, ct).ConfigureAwait(false);

        DFileTransferSummary serverSummary = await serverTask.ConfigureAwait(false);

        AssertEqual(1360u, chunkSize, "UDP chunk size");
        AssertTrue(ackRounds >= 2, $"Expected >= 2 selective ACK rounds, got {ackRounds}");
        AssertTrue(retransmitted >= 6, $"Expected >= 6 retransmitted blocks, got {retransmitted}");
        AssertTrue(serverSummary.SelectiveAckFramesSentOrReceived >= 2, "Server sent >= 2 FILE_DATA_ACK_FRAMEs");
        AssertEqual(3, serverSummary.ReceivedFiles.Count, "UDP received file count");

        VerifySha256Match(emptyPath, Path.Combine(ws.ReceiveDir, "zero.dat"));
        VerifySha256Match(unicodePath, Path.Combine(ws.ReceiveDir, "子目录", "cn.txt"));
        VerifySha256Match(multiBlockPath, Path.Combine(ws.ReceiveDir, "udp_payload.bin"));
    }

    private static async Task TestSimpleFileTcpMultiFileAsync(CancellationToken ct)
    {
        using TempWorkspace ws = new();
        string emptyFile = ws.WriteSyntheticFile("empty_note.txt", 0);
        string textFile = ws.WriteUtf8File("notes.md", "# Sample SimpleFile Markdown\nLine 2\n");
        string binFile = ws.WriteSyntheticFile("archive.bin", 148_500);

        SimpleFileSendItem[] batch =
        [
            new("empty_note.txt", emptyFile),
            new("docs/中文_notes.md", textFile),
            new("payloads/archive.bin", binFile),
        ];

        const string secretChallenge = "SimpleFile-Session-Secret-2026";
        await using SimpleFileServer server = new(ws.ReceiveDir, secretChallenge);
        Task<SimpleFileTransferResult> serverTask = server.AcceptAndReceiveAsync(ct);

        // Request version 5 -> must clamp to version 1
        SimpleFileClient client = new(requestedVersion: 5);
        ushort negotiatedVersion = await client.SendFilesAsync(server.Port, secretChallenge, batch, ct).ConfigureAwait(false);

        SimpleFileTransferResult result = await serverTask.ConfigureAwait(false);
        AssertEqual((ushort)1, negotiatedVersion, "Client clamped version == 1");
        AssertEqual((ushort)1, result.NegotiatedVersion, "Server clamped version == 1");
        AssertEqual(3, result.FileCount, "Batch file count");

        VerifySha256Match(emptyFile, Path.Combine(ws.ReceiveDir, "empty_note.txt"));
        VerifySha256Match(textFile, Path.Combine(ws.ReceiveDir, "docs", "中文_notes.md"));
        VerifySha256Match(binFile, Path.Combine(ws.ReceiveDir, "payloads", "archive.bin"));
    }

    private static async Task TestSimpleFileSecurityRejectionsAsync(CancellationToken ct)
    {
        using TempWorkspace ws = new();
        string sampleFile = ws.WriteSyntheticFile("ok.bin", 64);

        // 1. Wrong challenge token -> rejected via FixedTimeEquals
        await using (SimpleFileServer server = new(ws.ReceiveDir, expectedChallenge: "correct-horse-battery"))
        {
            Task<SimpleFileTransferResult> srvTask = server.AcceptAndReceiveAsync(ct);
            SimpleFileClient client = new(requestedVersion: 1);

            try
            {
                await client.SendFilesAsync(
                    server.Port,
                    "wrong-challenge-token",
                    [new SimpleFileSendItem("ok.bin", sampleFile)],
                    ct).ConfigureAwait(false);
            }
            catch (IOException)
            {
                // Expected when server immediately closes socket upon challenge mismatch.
            }

            await AssertThrowsAsync<CryptographicException>(() => srvTask).ConfigureAwait(false);
            AssertEqual(0, Directory.GetFiles(ws.ReceiveDir, "*", SearchOption.AllDirectories).Length, "Zero files written on bad challenge");
        }

        // 2. Client-side PathSafetyValidator rejects '..'
        AssertThrows<InvalidDataException>(() => _ = new SimpleFileSendItem("../evil.bin", sampleFile));

        // 3. Wire-level raw '..' path traversal injection rejected by SimpleFileServer
        await using (SimpleFileServer server = new(ws.ReceiveDir, expectedChallenge: "wire-pass"))
        {
            Task<SimpleFileTransferResult> srvTask = server.AcceptAndReceiveAsync(ct);

            using TcpClient rawClient = new();
            await rawClient.ConnectAsync(IPAddress.Loopback, server.Port, ct).ConfigureAwait(false);
            using NetworkStream rawStream = rawClient.GetStream();

            // Version 1 -> 1
            await rawStream.WriteAsync(new byte[] { 0x00, 0x01 }, ct).ConfigureAwait(false);
            byte[] verReply = new byte[2];
            await rawStream.ReadExactlyAsync(verReply, ct).ConfigureAwait(false);

            // Valid challenge "wire-pass"
            byte[] chal = Encoding.UTF8.GetBytes("wire-pass");
            byte[] chalHdr = new byte[2 + chal.Length];
            BinaryPrimitives.WriteUInt16BigEndian(chalHdr.AsSpan(0, 2), (ushort)chal.Length);
            chal.CopyTo(chalHdr.AsSpan(2));
            await rawStream.WriteAsync(chalHdr, ct).ConfigureAwait(false);

            // 14-byte batch summary: 1 file, 4 totalBytes
            byte[] batch = new byte[14];
            batch[0] = SimpleFileConstants.TagFileCount;
            BinaryPrimitives.WriteInt32BigEndian(batch.AsSpan(1, 4), 1);
            batch[5] = SimpleFileConstants.TagTotalFileSize;
            BinaryPrimitives.WriteInt64BigEndian(batch.AsSpan(6, 8), 4L);
            await rawStream.WriteAsync(batch, ct).ConfigureAwait(false);

            // Malicious TagFileName (0x10) with "../escape.bin"
            byte[] evilName = Encoding.UTF8.GetBytes("../escape.bin");
            byte[] namePacket = new byte[3 + evilName.Length];
            namePacket[0] = SimpleFileConstants.TagFileName;
            BinaryPrimitives.WriteUInt16BigEndian(namePacket.AsSpan(1, 2), (ushort)evilName.Length);
            evilName.CopyTo(namePacket.AsSpan(3));
            await rawStream.WriteAsync(namePacket, ct).ConfigureAwait(false);
            await rawStream.FlushAsync(ct).ConfigureAwait(false);

            await AssertThrowsAsync<InvalidDataException>(() => srvTask).ConfigureAwait(false);
            AssertEqual(0, Directory.GetFiles(ws.ReceiveDir, "*", SearchOption.AllDirectories).Length, "Zero files written on traversal attempt");
        }
    }

    private static async Task TestPipelineEndToEndAsync(CancellationToken ct)
    {
        byte[] preMasterSecret = RandomNumberGenerator.GetBytes(32);

        // Run 1: Full Pipeline over DFile TCP (AES-CBC + 0x1500/0x1501 key rotation + v800)
        using (TempWorkspace wsTcp = new())
        {
            string f1 = wsTcp.WriteSyntheticFile("empty.dat", 0);
            string f2 = wsTcp.WriteUtf8File("manifest.json", "{\"cleanRoom\":true,\"loopback\":\"127.0.0.1\"}");
            string f3 = wsTcp.WriteSyntheticFile("blob.bin", 48_000);

            DFileSendItem[] items =
            [
                new("empty.dat", f1),
                new("meta/manifest.json", f2),
                new("blob.bin", f3),
            ];

            SharePipelineResult tcpResult = await CleanSharePipelineCoordinator.ExecuteLoopbackSessionAsync(
                items,
                wsTcp.ReceiveDir,
                preMasterSecret,
                new SharePipelineOptions
                {
                    TransportType = DFileConnectionType.Tcp,
                    ControlCipherMode = NearbyCipherMode.AesCbc,
                    PerformSessionKeyRotation = true,
                },
                ct).ConfigureAwait(false);

            AssertEqual(ProximityState.Connected, tcpResult.SenderProximityState, "Pipeline TCP SenderProximityState");
            AssertEqual(ProximityState.Connected, tcpResult.ReceiverProximityState, "Pipeline TCP ReceiverProximityState");
            AssertEqual(1, tcpResult.KeyRotationGeneration, "Pipeline TCP KeyRotationGeneration");
            AssertEqual(DtcpSessionState.Completed, tcpResult.DtcpFinalState, "Pipeline TCP DtcpFinalState");
            AssertEqual(800, tcpResult.NegotiatedDtcpVersion, "Pipeline TCP NegotiatedDtcpVersion");
            AssertTrue(tcpResult.DFileSummary is not null, "Pipeline TCP DFileSummary present");

            VerifySha256Match(f1, Path.Combine(wsTcp.ReceiveDir, "empty.dat"));
            VerifySha256Match(f2, Path.Combine(wsTcp.ReceiveDir, "meta", "manifest.json"));
            VerifySha256Match(f3, Path.Combine(wsTcp.ReceiveDir, "blob.bin"));
        }

        // Run 2: Full Pipeline over Lossy DFile UDP (AES-CTR + key rotation + v600 downgrade + packet drops)
        using (TempWorkspace wsUdp = new())
        {
            string u1 = wsUdp.WriteUtf8File("说明.txt", "Pipeline + Nearby + DTCP + Lossy UDP 全链路测试");
            string u2 = wsUdp.WriteSyntheticFile("matrix.bin", 36_000);

            DFileSendItem[] items =
            [
                new("中文/说明.txt", u1),
                new("matrix.bin", u2),
            ];

            SharePipelineResult udpResult = await CleanSharePipelineCoordinator.ExecuteLoopbackSessionAsync(
                items,
                wsUdp.ReceiveDir,
                preMasterSecret,
                new SharePipelineOptions
                {
                    TransportType = DFileConnectionType.WlanUdp,
                    SenderDtcpVersion = DtcpProtocolConstants.Version800Number,
                    ReceiverDtcpVersion = DtcpProtocolConstants.Version600Number,
                    ControlCipherMode = NearbyCipherMode.AesCtr,
                    PerformSessionKeyRotation = true,
                    UdpPacketDropFilter = static (fileId, blockIdx, attempt) =>
                        fileId == 2 && attempt == 1 && (blockIdx == 0 || blockIdx == 10 || blockIdx == 20),
                },
                ct).ConfigureAwait(false);

            AssertEqual(DtcpSessionState.Completed, udpResult.DtcpFinalState, "Pipeline UDP DtcpFinalState");
            AssertEqual(600, udpResult.NegotiatedDtcpVersion, "Pipeline UDP NegotiatedDtcpVersion");
            AssertTrue(udpResult.DFileSummary!.SelectiveAckFramesSentOrReceived >= 1, "Pipeline UDP triggered selective ACK");

            VerifySha256Match(u1, Path.Combine(wsUdp.ReceiveDir, "中文", "说明.txt"));
            VerifySha256Match(u2, Path.Combine(wsUdp.ReceiveDir, "matrix.bin"));
        }
    }

    private static Task TestPathSafetyValidatorAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        AssertEqual("docs/report/summary.txt", PathSafetyValidator.ValidateSafeRelativePath(@"docs\report/summary.txt"), "Normalized slashes");

        string[] invalidPaths =
        [
            "",
            "   ",
            "../secret.txt",
            "a/b/../../secret.txt",
            "./current.txt",
            "/etc/passwd",
            @"\Windows\System32\cmd.exe",
            @"C:\temp\file.txt",
            "dir//empty_seg.txt",
            "bad:stream.txt",
            "trailing_dot.",
            "null\0char.txt",
        ];

        foreach (string bad in invalidPaths)
        {
            AssertThrows<InvalidDataException>(() => _ = PathSafetyValidator.ValidateSafeRelativePath(bad));
        }

        return Task.CompletedTask;
    }

    private static async Task TestPipelineRejectAndCancelAsync(CancellationToken ct)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using TempWorkspace ws = new();
        string f = ws.WriteSyntheticFile("doc.bin", 256);
        DFileSendItem[] items = [new("doc.bin", f)];

        SharePipelineResult rejected = await CleanSharePipelineCoordinator.ExecuteLoopbackSessionAsync(
            items,
            ws.ReceiveDir,
            secret,
            new SharePipelineOptions { ReceiverDecision = DtcpAuthorizationDecision.Reject },
            ct).ConfigureAwait(false);

        AssertEqual(DtcpSessionState.Rejected, rejected.DtcpFinalState, "Pipeline Reject state");
        AssertTrue(rejected.DFileSummary is null, "No DFile transfer on Reject");

        SharePipelineResult cancelled = await CleanSharePipelineCoordinator.ExecuteLoopbackSessionAsync(
            items,
            ws.ReceiveDir,
            secret,
            new SharePipelineOptions { ReceiverDecision = DtcpAuthorizationDecision.Cancel },
            ct).ConfigureAwait(false);

        AssertEqual(DtcpSessionState.Cancelled, cancelled.DtcpFinalState, "Pipeline Cancel state");
        AssertTrue(cancelled.DFileSummary is null, "No DFile transfer on Cancel");
    }

    private static void VerifySha256Match(string expectedFilePath, string actualFilePath)
    {
        if (!File.Exists(actualFilePath))
        {
            throw new InvalidOperationException($"Expected output file does not exist: '{actualFilePath}'.");
        }

        byte[] expectedBytes = File.ReadAllBytes(expectedFilePath);
        byte[] actualBytes = File.ReadAllBytes(actualFilePath);
        AssertEqual(expectedBytes.Length, actualBytes.Length, $"File size for '{Path.GetFileName(actualFilePath)}'");

        byte[] expectedHash = SHA256.HashData(expectedBytes);
        byte[] actualHash = SHA256.HashData(actualBytes);
        if (!CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
        {
            throw new InvalidOperationException(
                $"SHA-256 mismatch for '{actualFilePath}': expected {Convert.ToHexString(expectedHash)}, got {Convert.ToHexString(actualHash)}.");
        }
    }

    private static void AssertTrue(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"Assertion failed: {message}");
        }
    }

    private static void AssertEqual<T>(T expected, T actual, string label) where T : notnull
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException($"Assertion failed ({label}): expected '{expected}', actual '{actual}'.");
        }
    }

    private static void AssertThrows<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Expected exception {typeof(TException).Name}, but caught {ex.GetType().Name}: {ex.Message}");
        }

        throw new InvalidOperationException($"Expected exception {typeof(TException).Name}, but no exception was thrown.");
    }

    private static async Task AssertThrowsAsync<TException>(Func<Task> action) where TException : Exception
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (TException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Expected async exception {typeof(TException).Name}, but caught {ex.GetType().Name}: {ex.Message}");
        }

        throw new InvalidOperationException($"Expected async exception {typeof(TException).Name}, but no exception was thrown.");
    }

    private sealed class TempWorkspace : IDisposable
    {
        private readonly Random _rng = new(20261118);
        public string RootDir { get; }
        public string SourceDir { get; }
        public string ReceiveDir { get; }

        public TempWorkspace()
        {
            RootDir = Path.Combine(Path.GetTempPath(), $"CleanShareCase_{Guid.NewGuid():N}");
            SourceDir = Path.Combine(RootDir, "src");
            ReceiveDir = Path.Combine(RootDir, "dst");
            Directory.CreateDirectory(SourceDir);
            Directory.CreateDirectory(ReceiveDir);
        }

        public string WriteSyntheticFile(string relativeName, int byteCount)
        {
            string fullPath = Path.Combine(SourceDir, relativeName.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            byte[] data = new byte[byteCount];
            _rng.NextBytes(data);
            File.WriteAllBytes(fullPath, data);
            return fullPath;
        }

        public string WriteUtf8File(string relativeName, string content)
        {
            string fullPath = Path.Combine(SourceDir, relativeName.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            File.WriteAllText(fullPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return fullPath;
        }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(RootDir))
                {
                    Directory.Delete(RootDir, recursive: true);
                }
            }
            catch
            {
            }
        }
    }
}
