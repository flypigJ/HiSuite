using System.Security.Cryptography;
using CleanShare.DFile;
using CleanShare.Dtcp;
using CleanShare.Nearby;

namespace CleanShare.Pipeline;

/// <summary>
/// Configuration parameters for an end-to-end CleanShare session over 127.0.0.1.
/// </summary>
public sealed class SharePipelineOptions
{
    public DFileConnectionType TransportType { get; init; } = DFileConnectionType.Tcp;
    public int SenderDtcpVersion { get; init; } = DtcpProtocolConstants.Version800Number;
    public int ReceiverDtcpVersion { get; init; } = DtcpProtocolConstants.Version800Number;
    public NearbyCipherMode ControlCipherMode { get; init; } = NearbyCipherMode.AesCbc;
    public bool PerformSessionKeyRotation { get; init; } = true;
    public DtcpAuthorizationDecision ReceiverDecision { get; init; } = DtcpAuthorizationDecision.Confirm;
    public Func<ushort, uint, int, bool>? UdpPacketDropFilter { get; init; }
}

/// <summary>
/// Result of running a full CleanShare loopback pipeline session (Nearby + DTCP + DFile).
/// </summary>
public sealed record SharePipelineResult(
    ProximityState SenderProximityState,
    ProximityState ReceiverProximityState,
    int KeyRotationGeneration,
    DtcpSessionState DtcpFinalState,
    int NegotiatedDtcpVersion,
    DFileTransferSummary? DFileSummary,
    IReadOnlyList<int> ProgressPercentages);

/// <summary>
/// End-to-end session coordinator integrating:
/// 1. Nearby BLE 0xFE35 dual-segment P2P discovery + HKDF/AES/HMAC encrypted TLV bootstrap + 0x1500/0x1501 key rotation;
/// 2. DTCP dual-channel TCP version negotiation, WriteUtf preview delivery, and authorization;
/// 3. DFile high-speed block transfer (TCP or UDP with selective ACK retransmission) over 127.0.0.1.
/// </summary>
public static class CleanSharePipelineCoordinator
{
    private static readonly byte[] SyntheticLoopbackMac = BleSegmentA.ParseMacAddress("02:00:00:00:00:01");
    private static readonly byte[] HkdfContextInfo = "CleanShare.Pipeline.SessionBootstrap.v1"u8.ToArray();

    public static async Task<SharePipelineResult> ExecuteLoopbackSessionAsync(
        IReadOnlyList<DFileSendItem> filesToShare,
        string destinationDirectory,
        ReadOnlyMemory<byte> sharedPreMasterSecret,
        SharePipelineOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filesToShare);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);
        if (sharedPreMasterSecret.IsEmpty)
        {
            throw new ArgumentException("Shared pre-master secret must not be empty.", nameof(sharedPreMasterSecret));
        }

        options ??= new SharePipelineOptions();
        Directory.CreateDirectory(destinationDirectory);

        // -------------------------------------------------------------------------
        // Stage 1: Nearby BLE 0xFE35 Discovery, HKDF Derivation & Encrypted TLV Bootstrap
        // -------------------------------------------------------------------------
        byte[] peerSalt = RandomNumberGenerator.GetBytes(32);
        byte[] sessionTokenShort = RandomNumberGenerator.GetBytes(8);
        byte[] authNonce = RandomNumberGenerator.GetBytes(8);

        NearbySessionContext senderCrypto = NearbySessionContext.DeriveFromSharedSecret(
            sharedPreMasterSecret.Span,
            peerSalt,
            HkdfContextInfo,
            options.ControlCipherMode);

        NearbySessionContext receiverCrypto = NearbySessionContext.DeriveFromSharedSecret(
            sharedPreMasterSecret.Span,
            peerSalt,
            HkdfContextInfo,
            options.ControlCipherMode);

        ProximityStateMachine senderProximity = new();
        ProximityStateMachine receiverProximity = new();

        BleSegmentA senderSegA = new(SyntheticLoopbackMac, "SNDR0001");
        BleSegmentA receiverSegA = new(SyntheticLoopbackMac, "RCVR0001");

        senderProximity.Enable(senderSegA);
        receiverProximity.Enable(receiverSegA);

        // Sender advertises dual-segment BLE 0xFE35 frame containing encrypted authentication TLV in SegmentB
        byte[] authDigest = senderCrypto.ComputeAuthDigest(authNonce);
        TlvNode senderAdvRoot = TlvNode.FromContainer(0x0100,
        [
            TlvNode.FromUtf8(NearbyTlvTag.DeviceIdSummary, "CleanShare-Sender"),
            TlvNode.FromInt32(NearbyTlvTag.ChannelCapability, (int)options.TransportType),
            TlvNode.FromBytes(NearbyTlvTag.PeerSalt, peerSalt),
            TlvNode.FromBytes(NearbyTlvTag.AuthNonce, authNonce),
            TlvNode.FromBytes(NearbyTlvTag.AuthDigest, authDigest),
        ]);

        BleSegmentB senderSegB = new(senderCrypto.ProtectTlvNodes([senderAdvRoot]));
        BleDualSegmentAdvertisement wireAdv = BleDualSegmentAdvertisement.Decode(
            new BleDualSegmentAdvertisement(senderSegA, senderSegB).Encode());

        receiverProximity.OnPeerDiscovered(wireAdv.SegmentA, wireAdv.SegmentB);
        senderProximity.OnPeerDiscovered(BleSegmentA.Decode(receiverSegA.Encode()));

        // Receiver verifies sender's SegmentB authentication digest
        IReadOnlyList<TlvNode> advNodes = receiverCrypto.UnprotectTlvNodes(wireAdv.SegmentB.EncryptedPayload.Span);
        byte[] rxNonce = TlvCodec.FindTagRecursive(advNodes, NearbyTlvTag.AuthNonce)?.AsBytes()
            ?? throw new InvalidDataException("Missing AuthNonce in SegmentB.");
        byte[] rxDigest = TlvCodec.FindTagRecursive(advNodes, NearbyTlvTag.AuthDigest)?.AsBytes()
            ?? throw new InvalidDataException("Missing AuthDigest in SegmentB.");

        if (!receiverCrypto.VerifyAuthDigest(rxNonce, rxDigest))
        {
            throw new CryptographicException("Peer SegmentB AuthDigest verification failed.");
        }

        // Start DTCP server on 127.0.0.1 so its dynamic ports can be delivered in encrypted P2P TLV
        await using DtcpServer dtcpServer = new(options.ReceiverDtcpVersion);
        dtcpServer.AuthorizationHandler = (_, _) => Task.FromResult(options.ReceiverDecision);

        // Sender transitions to P2pNegotiating
        _ = senderProximity.BeginP2pNegotiation(senderCrypto,
        [
            TlvNode.FromInt32(NearbyTlvTag.LinkRole, 2),
            TlvNode.FromInt32(NearbyTlvTag.TransportProtocolVer, 2),
        ]);

        // Receiver builds encrypted bootstrap TLV (optionally rotating SessionKey + SessionIv via 0x1500/0x1501)
        List<TlvNode> receiverBootstrapNodes =
        [
            TlvNode.FromInt32(NearbyTlvTag.LinkRole, 1),
            TlvNode.FromUtf8(NearbyTlvTag.LinkEndpointHost, "127.0.0.1"),
            TlvNode.FromInt32(NearbyTlvTag.ControlPort, dtcpServer.CommandPort),
            TlvNode.FromInt32(NearbyTlvTag.DataPort, dtcpServer.PreviewPort),
            TlvNode.FromInt32(NearbyTlvTag.FrequencyChannel, 0),
            TlvNode.FromInt32(NearbyTlvTag.TransportProtocolVer, 2),
            TlvNode.FromBytes(NearbyTlvTag.SessionTokenShort, sessionTokenShort),
        ];

        byte[]? rotatedKey = null;
        byte[]? rotatedIv = null;
        if (options.PerformSessionKeyRotation)
        {
            rotatedKey = RandomNumberGenerator.GetBytes(16);
            rotatedIv = RandomNumberGenerator.GetBytes(16);
            receiverBootstrapNodes.AddRange(NearbySessionContext.CreateKeyRotationTlvs(rotatedKey, rotatedIv));
        }

        byte[] protectedBootstrap = receiverProximity.BeginP2pNegotiation(receiverCrypto,
        [
            TlvNode.FromContainer(0x0200, receiverBootstrapNodes),
        ]);

        if (rotatedKey is not null && rotatedIv is not null)
        {
            receiverCrypto.RotateSessionKeyAndIv(rotatedKey, rotatedIv);
        }

        receiverProximity.CompleteConnection("127.0.0.1", dtcpServer.CommandPort, dtcpServer.PreviewPort, linkRole: 1, sessionTokenShort);
        NegotiatedP2pLink senderLink = senderProximity.CompleteConnectionFromTlv(senderCrypto, protectedBootstrap);

        // Verify post-rotation session synchronization with a quick encrypted control ping
        byte[] postRotationCheck = receiverCrypto.ProtectControlPayload("SYNC-OK"u8);
        byte[] decryptedCheck = senderCrypto.UnprotectControlPayload(postRotationCheck);
        if (!decryptedCheck.AsSpan().SequenceEqual("SYNC-OK"u8))
        {
            throw new CryptographicException("Post-rotation control verification failed.");
        }

        // -------------------------------------------------------------------------
        // Stage 2 & 3: DTCP Dual-Channel Negotiation/Preview + DFile Block Transport
        // -------------------------------------------------------------------------
        string sessionId = Convert.ToHexString(senderLink.SessionTokenShort);
        List<DtcpPreviewItem> previewItems = new(filesToShare.Count);
        foreach (DFileSendItem item in filesToShare)
        {
            previewItems.Add(new DtcpPreviewItem(
                FileName: item.RelativeFileName,
                MimeTypeOrRelativePath: "application/octet-stream",
                Description: "CleanShare loopback item",
                FileSize: item.FileSize,
                ExtraTag: "v1"));
        }

        DFileTcpServer? activeTcpServer = null;
        DFileUdpServer? activeUdpServer = null;
        Task<DFileTransferSummary>? dfileServerSummaryTask = null;

        try
        {
            dtcpServer.DFileServerStarter = (_, ct) =>
            {
                if (options.TransportType == DFileConnectionType.Tcp)
                {
                    activeTcpServer = new DFileTcpServer(destinationDirectory);
                    dfileServerSummaryTask = activeTcpServer.AcceptAndReceiveAsync(ct);
                    return Task.FromResult((activeTcpServer.Port, (Task)dfileServerSummaryTask));
                }
                else
                {
                    activeUdpServer = new DFileUdpServer(destinationDirectory);
                    dfileServerSummaryTask = activeUdpServer.ReceiveSessionAsync(ct);
                    return Task.FromResult((activeUdpServer.Port, (Task)dfileServerSummaryTask));
                }
            };

            Task<DtcpSessionResult> serverSessionTask = dtcpServer.AcceptAndRunSessionAsync(cancellationToken);

            DtcpClient dtcpClient = new(options.SenderDtcpVersion);
            DtcpSessionResult clientSessionResult = await dtcpClient.RunSessionAsync(
                senderLink.ControlPort,
                senderLink.DataPort,
                sessionId,
                previewItems,
                transferDelegate: async (ctx, ct) =>
                {
                    await ctx.ReportPercentAsync(0, ct).ConfigureAwait(false);

                    if (options.TransportType == DFileConnectionType.Tcp)
                    {
                        DFileTcpClient tcpClient = new(sessionId: 1);
                        await tcpClient.SendFilesAsync(ctx.DFileServerPort, filesToShare, null, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        DFileUdpClient udpClient = new(sessionId: 1)
                        {
                            OutboundDataDropPredicate = options.UdpPacketDropFilter,
                        };
                        await udpClient.SendFilesAsync(ctx.DFileServerPort, filesToShare, null, ct).ConfigureAwait(false);
                    }

                    await ctx.ReportPercentAsync(100, ct).ConfigureAwait(false);
                    await ctx.NotifyBatchFinishAsync(ct).ConfigureAwait(false);
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);

            DtcpSessionResult serverSessionResult = await serverSessionTask.ConfigureAwait(false);
            DFileTransferSummary? dfileSummary = dfileServerSummaryTask is not null &&
                                                 serverSessionResult.FinalState == DtcpSessionState.Completed
                ? await dfileServerSummaryTask.ConfigureAwait(false)
                : null;

            return new SharePipelineResult(
                SenderProximityState: senderProximity.State,
                ReceiverProximityState: receiverProximity.State,
                KeyRotationGeneration: senderCrypto.KeyRotationGeneration,
                DtcpFinalState: serverSessionResult.FinalState,
                NegotiatedDtcpVersion: clientSessionResult.NegotiatedVersion,
                DFileSummary: dfileSummary,
                ProgressPercentages: serverSessionResult.ReportedPercentages);
        }
        finally
        {
            if (activeTcpServer is not null)
            {
                await activeTcpServer.DisposeAsync().ConfigureAwait(false);
            }

            activeUdpServer?.Dispose();
        }
    }
}
