using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using HwCommShare.Independent.Protocol;

namespace HwCommShare.Independent;

public sealed record SessionProbeResult(bool Success, string Outcome, bool AutoChannelEstablished,
    bool SignalChannelEstablished, int BusinessPacketsReceived, int SignalBusinessPacketsReceived,
    int ApplicationPayloadsSent, int TransportAcknowledgmentsSent, bool FullCommunicationSharingReady,
    int CapabilityResponsesSent, int RilPacketsReceived, bool? CapabilityResponsePeerAcceptanceConfirmed,
    string TerminationReason, int? SessionOpenPeerErrorCode,
    IReadOnlyList<object> Events)
{
    public bool InitialAutoChannelViaTcpDirect { get; init; }
    public int RilResponsesSent { get; init; }
    public bool RilVersionSupportResponded { get; init; }
    public bool RilHandshakeConfirmed { get; init; }
    public bool UserChannelEstablished { get; init; }
    public bool? NetworkServerAvailable { get; init; }
    public bool NetworkActivationRequested { get; init; }
    public bool NetworkActivationResponseReceived { get; init; }
    public bool NetworkActivationAccepted { get; init; }
    public int? NetworkActivationOperation { get; init; }
    public int? NetworkActivationResult { get; init; }
    public bool NetworkDeactivationSent { get; init; }
    public bool DataCallRequestSent { get; init; }
    public bool DataCallResponseReceived { get; init; }
    public bool DataCallActive { get; init; }
    public uint? DataCallStatus { get; init; }
    public bool DataCallConfigurationCandidate { get; init; }
}

/// <summary>
/// Bounded business probe after full authentication on the same owned BR socket.
/// Capability response is opt-in; passive probe behavior remains unchanged.
/// The caller must not reuse the socket after this method: final cancellation of a pending
/// read closes it according to WindowsRfcommTransport's partial-frame cancellation contract.
/// With BrSessionInbox, only the routed queue read is cancelled; the physical dispatcher remains owned by its caller.
/// </summary>
public static class SessionProbe
{
    public const string AutoSession = "com.huawei.boosterd.autohandshake";
    public const string SignalSession = "com.huawei.boosterd.signal";
    public const string UserSession = "com.huawei.boosterd.user";
    private const string PackageName = "org.hwcommshare.independent";
    private static readonly TimeSpan ObservationWindow = TimeSpan.FromSeconds(15);

    private sealed class Channel(short local, string name, string identity, byte[] key) : IDisposable
    {
        internal readonly short Local = local;
        internal readonly string Name = name;
        internal readonly string Identity = identity;
        internal readonly byte[] ApplicationKey = key;
        internal short? Remote;
        internal bool Closed;
        internal AuthenticatedProxyProtocol.BusinessAssembler? Assembler;
        internal readonly Dictionary<int, string> ReceivedSequences = new();
        public void Dispose()
        {
            Assembler?.Dispose();
            CryptographicOperations.ZeroMemory(ApplicationKey);
        }
    }

    public static async Task<SessionProbeResult> RunAsync(ISessionProbeTransport transport,
        string ownDeviceId, string ownUuid, string peerDeviceId, string peerUuid, string peerNetworkId,
        long authSeq, byte[] sessionKey, CancellationToken cancellationToken = default,
        BrControl? connectionControl = null, DateTimeOffset? pendingReferenceRetryAt = null,
        bool negotiateCapability = false, string? captureRilDirectory = null, bool initializeRil = false,
        string? captureControlDirectory = null, bool setupNetwork = false, bool setupDataCall = false, bool initialTcpDirectVerified = false)
    {
        ArgumentNullException.ThrowIfNull(transport);
        if(initialTcpDirectVerified && transport is not BrSessionInbox{InitialTcpDirectVerified:true})
            throw new InvalidOperationException("A validated initial TCP-direct session and routed BR inbox are required.");
        if(transport is BrSessionInbox && !initialTcpDirectVerified)
            throw new InvalidOperationException("A routed incoming session cannot create another initial handshake.");
        ArgumentNullException.ThrowIfNull(sessionKey);
        if (initializeRil && !negotiateCapability) throw new ArgumentException("RIL initialization requires capability negotiation.");
        if (setupDataCall && !setupNetwork) throw new ArgumentException("Data-call setup requires network activation.");
        if (setupNetwork && !initializeRil) throw new ArgumentException("Network setup requires RIL initialization.");
        if (sessionKey.Length != 32) throw new ArgumentException("A completed authentication's 32-byte key is required.");
        foreach (string id in new[] { ownDeviceId, ownUuid, peerDeviceId, peerUuid, peerNetworkId })
            if (string.IsNullOrWhiteSpace(id) || id.Length > 64 || id.IndexOf('\0') >= 0)
                throw new ArgumentException("A validated independent identity context is required.");
        if (authSeq <= 0 || (authSeq & 1) != 0) throw new ArgumentOutOfRangeException(nameof(authSeq));
        int localUid = GetCurrentWindowsUserRid();

        byte[] authKey = sessionKey.ToArray();
        short first = (short)RandomNumberGenerator.GetInt32(1, 32766);
        using var auto = new Channel(first, AutoSession, DeviceManagerProtocol.NewChannelIdentity(),
            RandomNumberGenerator.GetBytes(32));
        Channel? signal = null;
        Channel? user = null;
        bool userEstablished = false;
        var controls = connectionControl ?? new BrControl();
        var events = new List<object>();
        bool autoEstablished = initialTcpDirectVerified, signalEstablished = false;
        int businessCount = 0, signalBusinessCount = 0, ackCount = 0;
        int responsesSent = 0, rilPacketsReceived = 0, applicationSequence = 0;
        int rilResponsesSent = 0;
        bool rilVersionSupportResponseWritten = false;
        uint? negotiatedModem = null;
        RilInitialization? ril = null;
        bool? networkAvailable = null, networkDataSwitch = null, networkDataService = null;
        bool networkActivationRequested = false, networkDeactivationSent = false;
        int networkRequestsSent = 0;
        NetworkActivation.Response? networkResponse = null;
        DataCallSetup? dataCall = null;
        TimeSpan observationWindow = setupNetwork ? TimeSpan.FromSeconds(30) : ObservationWindow;
        int eventLimit = setupNetwork ? 384 : 128;
        int? sessionOpenPeerErrorCode = null;
        string terminationReason = "ObservationWindowElapsed";
        string outcome = "AutoChannelHandshakePending";
        bool protocolFailed = false;
        long outerSequence = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8)) & 0x3FFFFFFFFFFFFFFE;
        Task<ConnectionFrame>? read = null;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var watch = Stopwatch.StartNew();
        TimeSpan? referenceRetryAt = pendingReferenceRetryAt - DateTimeOffset.UtcNow;
        TimeSpan? successObservedAt = null;

        void Record(string kind, string? channel = null, object? detail = null)
            => events.Add(new { kind, channel, elapsedMs = watch.ElapsedMilliseconds, detail });
        async Task Send(byte[] bytes, int flag = 3, CancellationToken? token = null)
        {
            outerSequence = checked(outerSequence + 2);
            var before = transport.GetWriteStatistics();
            bool completed = false;
            try
            {
                await transport.WriteFrameAsync(new ConnectionFrame(13, outerSequence, flag, bytes),
                    TimeSpan.FromSeconds(3), token ?? lifetime.Token);
                completed = true;
            }
            finally
            {
                var after = transport.GetWriteStatistics();
                Record("ConnectionFrameWrite", detail: new
                {
                    module = 13, sequence = outerSequence, flag, proxyType = bytes.Length > 0 ? bytes[0] & 15 : -1,
                    expectedConnectionBytes = SoftBusFrames.HeaderLength + bytes.Length, completed,
                    completedFrameDelta = after.CompletedFrames - before.CompletedFrames,
                    completedByteDelta = after.CompletedFrameBytes - before.CompletedFrameBytes,
                    nativeSendCallDelta = after.NativeSendCalls - before.NativeSendCalls,
                    nativeSendByteDelta = after.NativeSendBytes - before.NativeSendBytes
                });
            }
        }
        async Task SendControl(byte type, Channel channel, CancellationToken? token = null)
        {
            if (channel.Remote is not short remote || channel.Closed) return;
            await Send(AuthenticatedProxyProtocol.CreateControl(type, channel.Local, remote, channel.Identity,
                authKey, authSeq), type == 3 ? 1 : 3, token);
        }
        async Task RespondToCapability(Channel channel, byte[] payload)
        {
            var request = CapabilityNegotiation.ParseRequest(payload);
            if (initializeRil)
            {
                if (negotiatedModem is not null && negotiatedModem != request.ModemId)
                    throw new InvalidDataException("Capability modem changed during RIL initialization.");
                ril ??= new RilInitialization(ownDeviceId, peerDeviceId, checked((int)request.ModemId));
                negotiatedModem = request.ModemId;
            }
            if (responsesSent >= 3) throw new InvalidDataException("Capability response retry limit reached.");
            byte[] response = CapabilityNegotiation.CreateResponse(payload);
            int sequence = checked(applicationSequence += 2);
            foreach (byte[] part in AuthenticatedProxyProtocol.CreateBusinessFrames(channel.Local,
                channel.Remote!.Value, channel.ApplicationKey, sequence, 0, response))
                await Send(part);
            responsesSent++;
            outcome = "CapabilityResponseSentPeerAcceptanceUnverified";
            Record("CapabilityResponseSent", channel.Name, new
            {
                sequence, bytes = response.Length, request.ModemId, request.CallShare, request.SmsShare,
                request.DataShare, sha256 = Hash(response), transportFlags = 0,
                peerAcceptanceConfirmed = (bool?)null
            });
        }
        async Task RespondToRil(Channel channel, byte[] payload)
        {
            if (ril is null) throw new InvalidDataException("RIL initialization arrived before capability negotiation.");
            var action = ril.Handle(payload);
            if (action.Response is byte[] response)
            {
                try
                {
                    int sequence = checked(applicationSequence += 2);
                    foreach (byte[] part in AuthenticatedProxyProtocol.CreateBusinessFrames(channel.Local,
                        channel.Remote!.Value, channel.ApplicationKey, sequence, 0, response))
                        await Send(part);
                    rilResponsesSent++;
                    // Preparation is not delivery: a timeout/partial write must never count as support sent.
                    if (action.MessageId == 14023) rilVersionSupportResponseWritten = true;
                    Record("RilInitializationResponseSent", channel.Name,
                        new { action.Kind, action.MessageId, sequence, bytes = response.Length, sha256 = Hash(response), transportFlags = 0 });
                }
                finally { CryptographicOperations.ZeroMemory(response); }
            }
            Record("RilInitializationObserved", channel.Name,
                new { action.Kind, action.MessageId, ril.HandshakeConfirmed,
                    VersionSupportResponded = rilVersionSupportResponseWritten });
        }
        async Task SendNetworkRequest(bool active, CancellationToken? token = null)
        {
            if (signal?.Remote is null || signal.Closed) throw new InvalidOperationException("Active signal channel is required.");
            byte[] message = NetworkActivation.CreateRequest(active);
            int sequence = checked(applicationSequence += 2);
            foreach (byte[] part in AuthenticatedProxyProtocol.CreateBusinessFrames(signal.Local,
                signal.Remote.Value, signal.ApplicationKey, sequence, 0, message))
                await Send(part, token: token);
            networkRequestsSent++;
            if (active) networkActivationRequested = true; else networkDeactivationSent = true;
            Record(active ? "NetworkActivationRequestSent" : "NetworkDeactivationRequestSent", SignalSession,
                new { sequence, bytes = message.Length, transportFlags = 0 });
        }
        async Task ObserveNetwork(Channel channel, uint? receiver, byte[] payload)
        {
            if (receiver == 3)
            {
                var status = NetworkControl.Parse(payload);
                if (status.MessageId == 14026)
                {
                    if (!networkActivationRequested) throw new InvalidDataException("Unsolicited network activation response.");
                    var response = NetworkActivation.ParseResponse(payload);
                    if (networkResponse is not null && networkResponse != response)
                        throw new InvalidDataException("Conflicting network activation responses.");
                    networkResponse = response;
                    Record("NetworkActivationResponseReceived", channel.Name, response);
                }
                else if (status.MessageId == DataCallSetup.ResponseMessageId && setupDataCall)
                {
                    if (dataCall is null) throw new InvalidDataException("Unsolicited setup response.");
                    var response = dataCall.Observe(payload);
                    Record("DataCallResponseReceived", channel.Name, response.Metadata());
                }
                else if (status.Kind != "Unknown")
                {
                    networkAvailable = status.ServerAvailable ?? networkAvailable;
                    networkDataSwitch = status.DataSwitchEnabled ?? networkDataSwitch;
                    networkDataService = status.DataServiceAvailable ?? networkDataService;
                    Record("NetworkControlObserved", channel.Name, status);
                }
            }
            // Match the recovered provider's eligibility gate; never infer availability from RIL alone.
            if (!networkActivationRequested && ril?.HandshakeConfirmed == true && rilVersionSupportResponseWritten &&
                networkAvailable == true && networkDataSwitch == true && networkDataService == true)
                await SendNetworkRequest(true);
            if (setupDataCall && networkResponse?.Accepted == true && dataCall is null)
            {
                if (signal?.Remote is null || signal.Closed || negotiatedModem is null || ril?.HandshakeConfirmed != true)
                    throw new InvalidOperationException("Data-call setup requires an initialized signal channel.");
                dataCall = new DataCallSetup(ownDeviceId, peerDeviceId, checked((int)negotiatedModem.Value),
                    (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue));
                byte[] message = dataCall.CreateRequest();
                try
                {
                    int sequence = checked(applicationSequence += 2);
                    foreach (byte[] part in AuthenticatedProxyProtocol.CreateBusinessFrames(signal.Local,
                        signal.Remote.Value, signal.ApplicationKey, sequence, 0, message)) await Send(part);
                    dataCall.MarkSent();
                    Record("DataCallRequestSent", SignalSession,
                        new { sequence, bytes = message.Length, requestNumber = DataCallSetup.RequestNumber, transportFlags = 0 });
                }
                finally { CryptographicOperations.ZeroMemory(message); }
            }
        }
        void Establish(Channel channel, short remote)
        {
            channel.Remote = remote;
            channel.Assembler = new AuthenticatedProxyProtocol.BusinessAssembler(channel.Local, remote, channel.ApplicationKey);
        }
        void ValidateControlIdentity(DeviceManagerProtocol.Packet packet, Channel channel, JsonElement root)
        {
            if (packet.SenderChannelId != channel.Remote || packet.ReceiverChannelId != channel.Local ||
                root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("IDENTITY", out var identity) ||
                identity.ValueKind != JsonValueKind.String || identity.GetString() != channel.Identity)
                throw new InvalidDataException("Proxy control channel/identity mismatch.");
        }

        Record("AuthenticatedContext", detail: new
        {
            uidSource = "WindowsCurrentUserRid",
            peerDeviceIdSha256 = Hash(Encoding.UTF8.GetBytes(peerDeviceId)),
            peerUuidSha256 = Hash(Encoding.UTF8.GetBytes(peerUuid)),
            peerNetworkIdSha256 = Hash(Encoding.UTF8.GetBytes(peerNetworkId))
        });
        try
        {
            if(initialTcpDirectVerified)Record("InitialAutoChannelVerifiedOnTcpDirect",AutoSession);
            else
            {
                await Send(AuthenticatedProxyProtocol.CreateHandshake(auto.Local, auto.Identity, ownUuid, PackageName,
                    AutoSession, AutoSession, auto.ApplicationKey, authKey, authSeq, Environment.ProcessId, localUid,
                    businessType: 2));
                Record("HandshakeSent", AutoSession);
            }
            while (watch.Elapsed < observationWindow && events.Count < eventLimit)
            {
                // One pending read is preserved while timers run; no polling read cancellations.
                read ??= transport.ReadFrameAsync(TimeSpan.FromSeconds(30), lifetime.Token);
                var tick = Task.Delay(100, lifetime.Token);
                Task ready = await Task.WhenAny(read, tick);
                lifetime.Token.ThrowIfCancellationRequested();
                if (ready == tick)
                {
                    if (referenceRetryAt is TimeSpan retryAt && watch.Elapsed >= retryAt)
                    {
                        await transport.WriteFrameAsync(controls.CreateReferenceRetry(), TimeSpan.FromSeconds(3), lifetime.Token);
                        referenceRetryAt = null;
                    }
                    // Continue pumping briefly after proof, so already queued transport ACKs are handled.
                    if (!negotiateCapability && successObservedAt is TimeSpan succeeded && watch.Elapsed - succeeded >= TimeSpan.FromSeconds(1)) break;
                    continue;
                }
                ConnectionFrame frame = await read;
                read = null;
                if (frame.Module == BrControl.Module)
                {
                    var result = controls.Handle(frame);
                    Record("BrControl", detail: new { method = result.Method, disposition = result.Disposition.ToString() });
                    if (result.Response is not null)
                        await transport.WriteFrameAsync(result.Response, TimeSpan.FromSeconds(3), lifetime.Token);
                    if (result.Disposition == BrControlDisposition.ReferenceRetryRequired)
                        referenceRetryAt = watch.Elapsed + BrControl.ReferenceRetryDelay;
                    if (result.Disposition == BrControlDisposition.CloseRequested)
                    {
                        outcome = "PeerRequestedBrClose";
                        terminationReason = outcome;
                        break;
                    }
                    if (result.Disposition is BrControlDisposition.Invalid or BrControlDisposition.Unsupported)
                        throw new InvalidDataException("Unsupported or invalid BR control during session probe.");
                    continue;
                }
                if (frame.Module != 13)
                {
                    Record("OtherConnectionModule", detail: new { frame.Module, bytes = frame.Payload.Length });
                    continue;
                }
                Record("ProxyFrameReceived", detail: new
                {
                    bytes = frame.Payload.Length, outerSequence = frame.Sequence,
                    proxyType = frame.Payload.Length >= 1 ? (int?)(frame.Payload[0] & 15) : null,
                    cipher = frame.Payload.Length >= 2 ? (int?)frame.Payload[1] : null
                });
                var packet = DeviceManagerProtocol.Parse(frame.Payload);
                Record("ProxyHeaderParsed", detail: new
                {
                    proxyType = packet.Type, cipher = packet.Cipher, sender = packet.SenderChannelId,
                    receiver = packet.ReceiverChannelId, reserved = packet.Reserved, bytes = packet.Payload.Length
                });
                if (packet.Type == 1)
                {
                    using var json = AuthenticatedProxyProtocol.DecryptControl(packet, authKey, authSeq);
                    Record("IncomingHandshakeDecrypted", detail: HandshakeMetadata(json.RootElement));
                    // Native LNN/inner-service handshakes can share this BR connection before signal.
                    // Authenticate/decrypt them, but never ACK them or route them as our application session.
                    if(initialTcpDirectVerified && json.RootElement.TryGetProperty("TYPE",out var appType) && appType.GetInt32()==3)
                    {
                        if(!json.RootElement.TryGetProperty("DEVICE_ID",out var nativePeer)||nativePeer.GetString()!=peerUuid)
                            throw new InvalidDataException("Native inner handshake peer UUID mismatch.");
                        Record("NativeInnerHandshakeNotOwned",detail:new{applicationType=3,acknowledged=false});
                        continue;
                    }
                    string expectedSession = setupNetwork &&
                        json.RootElement.TryGetProperty("DST_BUS_NAME", out var destination) &&
                        destination.ValueKind == JsonValueKind.String && destination.GetString() == UserSession
                        ? UserSession : SignalSession;
                    var incoming = AuthenticatedProxyProtocol.ParseIncomingHandshake(packet, json.RootElement, peerUuid, expectedSession);
                    bool transferredKeyOwnership = false;
                    try
                    {
                        if (incoming.SourceSession != expectedSession || incoming.TargetSession != expectedSession)
                            throw new InvalidDataException("Unexpected incoming business session name.");
                        if (negotiateCapability && incoming.BusinessType != 2)
                            throw new InvalidDataException("Capability negotiation requires a byte-type signal session.");
                        Channel? existing = expectedSession == UserSession ? user : signal;
                        if (expectedSession == UserSession && ril?.HandshakeConfirmed != true)
                            throw new InvalidDataException("User session arrived before confirmed RIL initialization.");
                        if (existing is not null)
                        {
                            if (existing.Closed || existing.Remote != incoming.PeerChannelId || existing.Identity != incoming.Identity ||
                                !CryptographicOperations.FixedTimeEquals(existing.ApplicationKey, incoming.SessionKey32))
                                throw new InvalidDataException("Unexpected replacement business channel.");
                            await Send(AuthenticatedProxyProtocol.CreateHandshakeAck(existing.Local, incoming, ownUuid,
                                PackageName, Environment.ProcessId, authKey, authSeq, localUid));
                            Record("DuplicateHandshakeAcknowledged", expectedSession);
                            continue;
                        }
                        var accepted = new Channel((short)(first + (expectedSession == UserSession ? 2 : 1)),
                            expectedSession, incoming.Identity, incoming.SessionKey32);
                        if (expectedSession == UserSession) user = accepted; else signal = accepted;
                        transferredKeyOwnership = true;
                        Establish(accepted, incoming.PeerChannelId);
                        await Send(AuthenticatedProxyProtocol.CreateHandshakeAck(accepted.Local, incoming, ownUuid,
                            PackageName, Environment.ProcessId, authKey, authSeq, localUid));
                        if (expectedSession == UserSession) userEstablished = true; else signalEstablished = true;
                        outcome = expectedSession == UserSession ? "UserChannelEstablishedAwaitingNetwork" : "SignalChannelEstablishedAwaitingBusiness";
                        Record(expectedSession == UserSession ? "IncomingUserEstablished" : "IncomingSignalEstablished",
                            expectedSession, new { sender = accepted.Remote, receiver = accepted.Local });
                    }
                    finally { if (!transferredKeyOwnership) CryptographicOperations.ZeroMemory(incoming.SessionKey32); }
                    continue;
                }
                Channel channel = packet.ReceiverChannelId == auto.Local ? auto
                    : signal is not null && packet.ReceiverChannelId == signal.Local ? signal
                    : user is not null && packet.ReceiverChannelId == user.Local ? user
                    : throw new InvalidDataException("Unknown proxy destination channel.");
                if (channel.Closed) throw new InvalidDataException("Received a packet on a closed proxy channel.");
                if (packet.Type == 2 && channel == auto && auto.Remote is null)
                {
                    using var json = AuthenticatedProxyProtocol.DecryptControl(packet, authKey, authSeq);
                    short remote = AuthenticatedProxyProtocol.ValidateHandshakeAck(packet, json.RootElement,
                        auto.Local, auto.Identity, peerUuid);
                    Establish(auto, remote);
                    autoEstablished = true;
                    outcome = "AutoChannelEstablishedAwaitingSignal";
                    Record("AutoChannelEstablished", AutoSession, new { sender = auto.Remote, receiver = auto.Local });
                    if (signalEstablished && signalBusinessCount > 0) successObservedAt ??= watch.Elapsed;
                    continue;
                }
                if (packet.Type is 3 or 4 or 5)
                {
                    using var json = AuthenticatedProxyProtocol.DecryptControl(packet, authKey, authSeq);
                    ValidateControlIdentity(packet, channel, json.RootElement);
                    Record("ProxyControl", channel.Name, new { type = packet.Type });
                    if (packet.Type == 4) await SendControl(5, channel);
                    if (packet.Type == 3)
                    {
                        channel.Closed = true;
                        if (auto.Closed && signal is { Closed: true } && (user is null || user.Closed))
                        {
                            terminationReason = "OwnedChannelsClosedByPeer";
                            break;
                        }
                    }
                    // Auto closing can precede the phone's signal connection; keep waiting for it.
                    continue;
                }
                if (packet.Type != 0 || channel.Remote is null || packet.SenderChannelId != channel.Remote)
                    throw new InvalidDataException("Unexpected proxy packet type or peer channel.");
                var business = channel.Assembler!.Accept(packet);
                if (business is null) continue;
                try
                {
                    if (business.Flags == 1)
                    {
                        if (business.Payload.Length != 4) throw new InvalidDataException("Invalid transport ACK size.");
                        int acknowledged = BinaryPrimitives.ReadInt32BigEndian(business.Payload);
                        Record("TransportAcknowledgmentReceived", channel.Name, new { sequence = acknowledged });
                        continue;
                    }
                    if (business.Flags is not (0 or 2))
                        throw new InvalidDataException("Unsupported application packet flags.");
                    if (business.Flags == 2)
                    {
                        byte[] ack = new byte[4];
                        BinaryPrimitives.WriteInt32BigEndian(ack, business.Sequence);
                        foreach (byte[] ackFrame in AuthenticatedProxyProtocol.CreateBusinessFrames(channel.Local,
                            channel.Remote.Value, channel.ApplicationKey, business.Sequence, 1, ack))
                            await Send(ackFrame);
                        ackCount++;
                    }
                    uint? receiver = null, declaredPayloadLength = null;
                    if (channel == signal || channel == user)
                    {
                        var header = ValidateBusinessEnvelope(business.Payload);
                        receiver = header.Receiver;
                        declaredPayloadLength = header.PayloadLength;
                        if (negotiateCapability && receiver == 1 && business.Flags != 0)
                            throw new InvalidDataException("Capability negotiation request requires byte transport.");
                        if (initializeRil && receiver == 7 && business.Flags != 0)
                            throw new InvalidDataException("RIL initialization requires byte transport.");
                    }
                    string hash = Hash(business.Payload);
                    if (channel.ReceivedSequences.TryGetValue(business.Sequence, out string? previousHash))
                    {
                        if (previousHash != hash) throw new InvalidDataException("Conflicting application sequence reuse.");
                        Record("DuplicateBusinessPacket", channel.Name, new { sequence = business.Sequence, bytes = business.Payload.Length });
                        if (negotiateCapability && channel == signal && receiver == 1)
                            await RespondToCapability(channel, business.Payload);
                        if (initializeRil && channel == signal && receiver == 7)
                            await RespondToRil(channel, business.Payload);
                        continue;
                    }
                    channel.ReceivedSequences.Add(business.Sequence, hash);
                    if (business.Payload.Length == 0) throw new InvalidDataException("Empty application payload.");
                    businessCount++;
                    if (channel == signal) signalBusinessCount++;
                    if (channel == signal && receiver == 7) rilPacketsReceived++;
                    if (channel == signal && receiver == 7 && captureRilDirectory is not null)
                    {
                        // Explicit local diagnostics only: never include payload bodies in public JSON/logs.
                        string file = $"ril-{rilPacketsReceived:D3}-{Guid.NewGuid():N}-private.bin";
                        using var capture = new FileStream(Path.Combine(captureRilDirectory, file),
                            FileMode.CreateNew, FileAccess.Write, FileShare.None);
                        capture.Write(business.Payload);
                        Record("RilPayloadCaptured", channel.Name, new { file, sha256 = hash, bytes = business.Payload.Length });
                    }
                    if ((channel == signal || channel == user) && receiver is 3 or 10 && captureControlDirectory is not null)
                    {
                        string file = $"control-{receiver}-{signalBusinessCount:D3}-{Guid.NewGuid():N}-private.bin";
                        using var capture = new FileStream(Path.Combine(captureControlDirectory, file),
                            FileMode.CreateNew, FileAccess.Write, FileShare.None);
                        capture.Write(business.Payload);
                        Record("ControlPayloadCaptured", channel.Name, new { file, sha256 = hash, bytes = business.Payload.Length });
                    }
                    Record("BusinessPacketReceived", channel.Name, new
                    {
                        sequence = business.Sequence, flags = business.Flags, bytes = business.Payload.Length,
                        sha256 = hash, senderChannel = channel.Remote, receiverChannel = channel.Local,
                        businessReceiver = receiver, declaredPayloadLength
                    });
                    if (negotiateCapability && channel == signal && receiver == 1)
                        await RespondToCapability(channel, business.Payload);
                    if (initializeRil && channel == signal && receiver == 7)
                        await RespondToRil(channel, business.Payload);
                    if (setupNetwork && (channel == signal || channel == user))
                    {
                        if (business.Flags != 0) throw new InvalidDataException("Network control requires byte transport.");
                        await ObserveNetwork(channel, receiver, business.Payload);
                    }
                    if (autoEstablished && signalEstablished && signalBusinessCount > 0)
                    {
                        if (!negotiateCapability) outcome = "AutoSignalAndBusinessPayloadVerified";
                        successObservedAt ??= watch.Elapsed;
                    }
                }
                finally { CryptographicOperations.ZeroMemory(business.Payload); }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { terminationReason = outcome = "SessionProbeDeadline"; }
        catch (TimeoutException) { terminationReason = outcome = "SessionProbeDeadline"; }
        catch (EndOfStreamException) { terminationReason = outcome = "PeerClosedConnection"; }
        catch (Exception error) when (error is InvalidDataException or CryptographicException or JsonException or
            SocketException or NotSupportedException or OverflowException or ArgumentException or
            InvalidOperationException or KeyNotFoundException or FormatException)
        {
            protocolFailed = true;
            outcome = "SessionProtocolValidationFailed";
            terminationReason = outcome;
            sessionOpenPeerErrorCode = error.Data["PeerErrorCode"] as int?;
            Record("Failure", detail: new
            {
                errorType = error.GetType().Name,
                errorMethod = error.TargetSite?.Name,
                errorReason = SafeFailureReason(error),
                peerErrorCode = error.Data["PeerErrorCode"] is int peerCode ? (int?)peerCode : null
            });
        }
        finally
        {
            if (networkActivationRequested && signal is { Remote: not null, Closed: false })
            {
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await SendNetworkRequest(false, cleanup.Token);
                }
                catch (Exception error) { Record("NetworkDeactivationFailed", SignalSession, new { errorType = error.GetType().Name }); }
            }
            // Best-effort protocol close of only these owned channels, while the reader still runs.
            foreach (Channel? channel in new[] { user, signal, auto })
            {
                if (channel is null || channel.Remote is null || channel.Closed) continue;
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await SendControl(3, channel, cleanup.Token);
                    Record("OwnedChannelResetSent", channel.Name);
                }
                catch (Exception error) { Record("OwnedChannelResetFailed", channel.Name, new { errorType = error.GetType().Name }); }
            }
            lifetime.Cancel();
            if (read is not null) { try { await read; } catch { } }
            signal?.Dispose();
            user?.Dispose();
            CryptographicOperations.ZeroMemory(authKey);
        }
        if (events.Count >= eventLimit && !protocolFailed) terminationReason = "SessionProbeEventLimit";
        bool success = !protocolFailed && autoEstablished && signalEstablished && signalBusinessCount > 0 &&
            (!negotiateCapability || responsesSent > 0) &&
            (!initializeRil || (ril?.HandshakeConfirmed == true && rilVersionSupportResponseWritten && rilResponsesSent >= 2)) &&
            (!setupNetwork || (networkActivationRequested && networkResponse?.Accepted == true)) &&
            (!setupDataCall || (dataCall?.Result?.ConfigurationCandidate == true && userEstablished));
        if (success) outcome = setupDataCall ? "DataCallConfigurationReceivedDataPlaneUnverified" : setupNetwork ? "NetworkActivationAcceptedDataPlaneUnverified" :
            initializeRil ? "RilInitializationHandshakeConfirmed" :
            negotiateCapability ? "CapabilityResponseSentPeerAcceptanceUnverified" : "AutoSignalAndBusinessPayloadVerified";
        else if (setupDataCall && !protocolFailed) outcome = dataCall?.Result is not null
            ? (dataCall.Result.CallActive ? "DataCallBearerOrConfigurationUnverified" : "DataCallRejected") : "DataCallSetupIncomplete";
        else if (setupNetwork && !protocolFailed) outcome = networkResponse is not null ? "NetworkActivationRejected" : "NetworkActivationIncomplete";
        else if (initializeRil && !protocolFailed) outcome = "RilInitializationIncomplete";
        else if (events.Count >= eventLimit && !protocolFailed) outcome = "SessionProbeEventLimit";
        return new(success, outcome, autoEstablished, signalEstablished, businessCount, signalBusinessCount,
            ApplicationPayloadsSent: responsesSent + rilResponsesSent + networkRequestsSent + (dataCall?.Sent == true ? 1 : 0), ackCount, FullCommunicationSharingReady: false,
            responsesSent, rilPacketsReceived, CapabilityResponsePeerAcceptanceConfirmed: null,
            terminationReason, sessionOpenPeerErrorCode, events)
        {
            DataCallRequestSent = dataCall?.Sent == true,
            DataCallResponseReceived = dataCall?.Result is not null,
            DataCallActive = dataCall?.Result?.CallActive == true,
            DataCallStatus = dataCall?.Result?.Status,
            DataCallConfigurationCandidate = dataCall?.Result?.ConfigurationCandidate == true,
            InitialAutoChannelViaTcpDirect = initialTcpDirectVerified,
            RilResponsesSent = rilResponsesSent,
            UserChannelEstablished = userEstablished,
            NetworkServerAvailable = networkAvailable,
            NetworkActivationRequested = networkActivationRequested,
            NetworkActivationResponseReceived = networkResponse is not null,
            NetworkActivationAccepted = networkResponse?.Accepted == true,
            NetworkActivationOperation = networkResponse?.Operation,
            NetworkActivationResult = networkResponse?.Result,
            NetworkDeactivationSent = networkDeactivationSent,
            RilVersionSupportResponded = rilVersionSupportResponseWritten,
            RilHandshakeConfirmed = ril?.HandshakeConfirmed == true
        };
    }

    public static bool CanRetryServiceStartup(SessionProbeResult result) =>
        result.SessionOpenPeerErrorCode == -426115007 && !result.AutoChannelEstablished &&
        !result.SignalChannelEstablished && result.ApplicationPayloadsSent == 0;

    private static string Hash(ReadOnlySpan<byte> data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static object HandshakeMetadata(JsonElement root)
    {
        // Only field names and explicit protocol-option integers; never identifiers, keys or string values.
        var fieldNames = root.EnumerateObject().Take(128).Select(field =>
            field.Name.Length <= 64 && field.Name.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')
                ? field.Name : "<noncanonical-field>").ToArray();
        var options = new Dictionary<string, long?>();
        foreach (string name in new[] { "TYPE", "TRANS_CAPABILITY", "ENCRYPT", "ALGORITHM", "CRC",
            "BUSINESS_TYPE", "TRANS_FLAGS", "FIRST_DATA_SIZE", "MTU_SIZE" })
            options[name] = root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number &&
                value.TryGetInt64(out long number) ? number : null;
        return new { fieldNames, options };
    }

    private static string? SafeFailureReason(Exception error)
    {
        if (error is not (InvalidDataException or NotSupportedException)) return null;
        Type? declaring = error.TargetSite?.DeclaringType;
        // Reviewed codec throws are static messages, except its strictly parsed Int32 peer error code.
        // Do not include BCL JSON/base64/socket messages or DeviceManagerProtocol's older raw-JSON ACK error.
        bool reviewed = declaring == typeof(AuthenticatedProxyProtocol) ||
            declaring == typeof(AuthenticatedProxyProtocol.BusinessAssembler) || declaring == typeof(SoftBusFrames) ||
            declaring == typeof(CapabilityNegotiation) || declaring == typeof(RilEnvelope) ||
            declaring == typeof(RilInitialization) || declaring == typeof(NetworkControl) || declaring == typeof(NetworkActivation) || declaring == typeof(DataCallSetup) ||
            declaring == typeof(SessionProbe) || declaring?.DeclaringType == typeof(SessionProbe) ||
            (declaring == typeof(DeviceManagerProtocol) && error.TargetSite?.Name == nameof(DeviceManagerProtocol.Parse));
        return reviewed ? error.Message : null;
    }

    private static int GetCurrentWindowsUserRid()
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        string sid = current.User?.Value ?? throw new InvalidOperationException("Current Windows user SID is unavailable.");
        int separator = sid.LastIndexOf('-');
        if (separator < 0 || !int.TryParse(sid.AsSpan(separator + 1), NumberStyles.None,
            CultureInfo.InvariantCulture, out int rid) || rid < 0)
            throw new NotSupportedException("Current Windows user RID does not fit the peer's UID field.");
        return rid;
    }

    // The business Message inside decrypted session bytes has its own 20-byte LE header.
    // SessionData207.InspectNativeBytes confirms receiver@12 and payloadLength@16.
    private static (uint Receiver, uint PayloadLength) ValidateBusinessEnvelope(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 20) throw new InvalidDataException("Truncated communication-sharing business header.");
        uint payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(bytes[16..]);
        if (payloadLength != (uint)(bytes.Length - 20))
            throw new InvalidDataException("Communication-sharing business length mismatch.");
        return (BinaryPrimitives.ReadUInt32LittleEndian(bytes[12..]), payloadLength);
    }

    public static void SelfTest()
    {
        CapabilityNegotiation.SelfTest();
        var coldStart = new SessionProbeResult(false, "SessionProtocolValidationFailed", false, false,
            0, 0, 0, 0, false, 0, 0, null, "SessionProtocolValidationFailed", -426115007, []);
        if (!CanRetryServiceStartup(coldStart) || CanRetryServiceStartup(coldStart with { SessionOpenPeerErrorCode = -1 }) ||
            CanRetryServiceStartup(coldStart with { AutoChannelEstablished = true }) ||
            CanRetryServiceStartup(coldStart with { SignalChannelEstablished = true }) ||
            CanRetryServiceStartup(coldStart with { ApplicationPayloadsSent = 1 }))
            throw new InvalidOperationException("Service startup retry boundary failed.");
        using (var diagnostic = JsonDocument.Parse("{\"SESSION_KEY\":\"secret-key-value\",\"DEVICE_ID\":\"secret-device-value\",\"TRANS_CAPABILITY\":3,\"ENCRYPT\":\"bad-private-value\"}"))
        {
            string metadata = JsonSerializer.Serialize(HandshakeMetadata(diagnostic.RootElement));
            if (metadata.Contains("secret-", StringComparison.Ordinal) || metadata.Contains("bad-private", StringComparison.Ordinal) ||
                !metadata.Contains("\"TRANS_CAPABILITY\":3", StringComparison.Ordinal))
                throw new InvalidOperationException("Handshake diagnostics exposed a string value or omitted numeric metadata.");
        }
        try { DeviceManagerProtocol.Parse([]); }
        catch (InvalidDataException error)
        {
            if (SafeFailureReason(error) != "Invalid proxy packet size.")
                throw new InvalidOperationException("Reviewed diagnostic reason was not retained.");
        }
        if (SafeFailureReason(new InvalidDataException("unreviewed secret")) is not null)
            throw new InvalidOperationException("Unreviewed diagnostic reason was retained.");
        // Vary sizes/receivers: validation is structural, not a whitelist of earlier vendor samples.
        foreach (int length in new[] { 20, 38, 84, 220, 324, 357 })
        {
            byte[] packet = new byte[length];
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(12), 987);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(16), (uint)(length - 20));
            var result = ValidateBusinessEnvelope(packet);
            if (result.Receiver != 987 || result.PayloadLength != length - 20)
                throw new InvalidOperationException("Business envelope fixture failed.");
            packet[16] ^= 1;
            Reject(packet);
        }
        Reject(new byte[19]);
        byte[] overflow = new byte[20];
        BinaryPrimitives.WriteUInt32LittleEndian(overflow.AsSpan(16), uint.MaxValue);
        Reject(overflow);
        static void Reject(byte[] bytes)
        {
            try { ValidateBusinessEnvelope(bytes); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Invalid business length was accepted.");
        }
    }
}
