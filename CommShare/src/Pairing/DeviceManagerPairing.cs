using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using HwCommShare.Independent.Protocol;

namespace HwCommShare.Independent;

internal static class DeviceManagerPairing
{
    private const string PackageName = "org.hwcommshare.independent";
    private sealed class Channel(short local, string name)
    {
        internal short Local = local;
        internal short? Remote;
        internal string Identity = DeviceManagerProtocol.NewChannelIdentity();
        internal string Name = name;
    }

    internal static async Task<object> RunAsync(WindowsRfcommTransport transport, LocalIdentity identity,
        string stateDirectory, string pinFile, string? progressFile, CancellationToken cancellationToken)
    {
        // A PIN belongs to the current phone confirmation only. Never consume an old file.
        if (File.Exists(pinFile)) throw new InvalidOperationException("Stale PIN input must be removed before pairing.");
        string deviceName = WindowsDeviceInfo.ProtocolName(WindowsDeviceInfo.AdvertisedName());
        short first = (short)RandomNumberGenerator.GetInt32(1, 32766);
        var bindingStore = new IndependentBindingStore(stateDirectory);
        byte[] ownSeed = bindingStore.GetOrCreatePendingSeed(identity.DeviceId);
        var resident = new Channel(first, DeviceManagerProtocol.ResidentSession);
        var group = new Channel((short)(first + 1), HiChainPakeV1Client.GroupSession);
        long sequence = 0;
        var control = new BrControl();
        var events = new List<object>();
        var report = new Dictionary<string, object?>
        {
            ["paired"] = false, ["authenticated"] = false, ["events"] = events,
            ["implementedPairingProtocol"] = IndependentBindingStore.EcSpekeProtocol,
            ["outcome"] = "ProxyHandshakePending", ["sessionName"] = resident.Name
        };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(180));
        Task<ConnectionFrame>? read = null;
        Task<byte[]>? pinRead = null;
        HiChainPakeV1Client? pake = null;
        JsonElement? confirmation = null;
        string? requestToken = null;
        int pakeStage = 0;
        DateTimeOffset? referenceRetryAt = null;
        DateTimeOffset? finishDrainUntil = null;
        DateTimeOffset nextKeepalive = DateTimeOffset.UtcNow.AddSeconds(15);

        async Task Progress(string outcome)
        {
            report["outcome"] = outcome;
            if (progressFile is null) return;
            string temporary = progressFile + ".tmp";
            await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(new
            {
                timeUtc = DateTimeOffset.UtcNow, outcome, eventCount = events.Count,
                paired = report["paired"], authenticated = false
            }), cancellationToken);
            File.Move(temporary, progressFile, true);
        }
        async Task Send(byte[] payload, int flag = 3)
        {
            sequence += 2;
            await transport.WriteFrameAsync(new ConnectionFrame(13, sequence, flag, payload),
                TimeSpan.FromSeconds(5), deadline.Token);
        }
        async Task Open(Channel channel) => await Send(DeviceManagerProtocol.CreateHandshake(channel.Local,
            channel.Identity, identity.DeviceId, PackageName, sessionName: channel.Name));
        async Task Data(Channel channel, byte[] data) => await Send(DeviceManagerProtocol.CreatePlainData(
            channel.Local, channel.Remote ?? throw new InvalidOperationException(), data));

        try
        {
            await Open(resident);
            await Progress("ProxyHandshakePending");
            while (events.Count < 128)
            {
                read ??= transport.ReadFrameAsync(TimeSpan.FromSeconds(180), deadline.Token);
                var tick = Task.Delay(1000, deadline.Token);
                var ready = pinRead is null ? await Task.WhenAny(read, tick) : await Task.WhenAny(read, pinRead, tick);
                deadline.Token.ThrowIfCancellationRequested();
                if (pinRead is not null && ready == pinRead)
                {
                    byte[] pin = await pinRead;
                    pinRead = null;
                    try
                    {
                        var response = confirmation ?? throw new InvalidOperationException();
                        var request = response.GetProperty("REQUESTID");
                        long requestId = request.ValueKind == JsonValueKind.String
                            ? long.Parse(request.GetString()!, CultureInfo.InvariantCulture) : request.GetInt64();
                        pake = new HiChainPakeV1Client(pin, identity.DeviceId, response.GetProperty("groupId").GetString()!,
                            response.GetProperty("GROUPNAME").GetString()!, requestId, useEc: true);
                    }
                    finally { CryptographicOperations.ZeroMemory(pin); }
                    await Open(group);
                    await Progress("GroupChannelHandshakePending");
                    continue;
                }
                if (ready == tick)
                {
                    if (finishDrainUntil is not null && DateTimeOffset.UtcNow >= finishDrainUntil)
                    {
                        await Progress("IndependentBindingPersistedPhoneTrustUnverified"); break;
                    }
                    if (referenceRetryAt is not null && DateTimeOffset.UtcNow >= referenceRetryAt)
                    {
                        await transport.WriteFrameAsync(control.CreateReferenceRetry(), TimeSpan.FromSeconds(5), deadline.Token);
                        referenceRetryAt = null;
                    }
                    if (DateTimeOffset.UtcNow >= nextKeepalive)
                    {
                        foreach (var channel in new[] { resident, group })
                            if (channel.Remote is short remote)
                                await Send(ProxyControl.CreateKeepalive(channel.Local, remote, channel.Identity));
                        nextKeepalive = DateTimeOffset.UtcNow.AddSeconds(15);
                    }
                    continue;
                }
                var frame = await read;
                read = null;
                var entry = new Dictionary<string, object?>
                {
                    ["module"] = frame.Module, ["bytes"] = frame.Payload.Length,
                    ["sha256"] = Program.Hash(frame.Payload)
                };
                events.Add(entry);
                if (frame.Module == BrControl.Module)
                {
                    var handled = control.Handle(frame);
                    entry["controlDisposition"] = handled.Disposition.ToString();
                    if (handled.Response is not null)
                        await transport.WriteFrameAsync(handled.Response, TimeSpan.FromSeconds(5), deadline.Token);
                    if (handled.Disposition == BrControlDisposition.CloseRequested)
                    {
                        await Progress("PeerRequestedClose"); break;
                    }
                    if (handled.Disposition == BrControlDisposition.ReferenceRetryRequired)
                    {
                        referenceRetryAt = DateTimeOffset.UtcNow + BrControl.ReferenceRetryDelay;
                    }
                    if (handled.Disposition is BrControlDisposition.Invalid or BrControlDisposition.Unsupported)
                    {
                        await Progress("UnsupportedOrInvalidBrControl"); break;
                    }
                    continue;
                }
                if (frame.Module != 13) continue;
                var packet = DeviceManagerProtocol.Parse(frame.Payload);
                entry["proxyType"] = packet.Type;
                entry["cipher"] = packet.Cipher;
                Channel channelForPacket = packet.ReceiverChannelId == resident.Local ? resident
                    : packet.ReceiverChannelId == group.Local ? group
                    : throw new InvalidDataException("Unknown proxy channel.");
                entry["channel"] = channelForPacket.Name;
                if (channelForPacket.Remote is short establishedRemote)
                {
                    var handled = ProxyControl.Handle(packet, channelForPacket.Local, establishedRemote, channelForPacket.Identity);
                    if (handled.Disposition != ProxyControlDisposition.NotControl)
                    {
                        entry["proxyControl"] = handled.Disposition.ToString();
                        if (handled.Response is not null) await Send(handled.Response);
                        if (handled.Disposition is ProxyControlDisposition.Reset or ProxyControlDisposition.Invalid)
                        {
                            await Progress("ProxyChannelClosedOrInvalid"); break;
                        }
                        continue;
                    }
                }
                using var json = DeviceManagerProtocol.ParsePlainJson(packet);
                var root = json.RootElement;
                entry["jsonFields"] = root.EnumerateObject().Select(property => property.Name).ToArray();
                foreach (string field in new[] { "ERR_CODE", "ERROR_CODE", "MSG_TYPE", "REPLY", "AUTHTYPE", "CRYPTO_SUPPORT", "CRYPTOSUPPORT", "bindLevel", "message", "groupErrorMsg" })
                    if (root.TryGetProperty(field, out var value) && value.ValueKind is
                        JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
                        entry[field] = value.Clone();
                if (root.TryGetProperty("payload", out var payload))
                {
                    if (payload.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Invalid HiChain payload.");
                    entry["payloadFields"] = payload.EnumerateObject().Select(property => property.Name).ToArray();
                    if (payload.TryGetProperty("version", out var version)) entry["protocolVersion"] = version.Clone();
                    if (payload.TryGetProperty("errorCode", out var error) && error.ValueKind == JsonValueKind.Number)
                    {
                        entry["errorCode"] = error.Clone();
                        report["peerErrorCode"] = error.GetInt32();
                        await Progress(error.GetInt32() == 16387 ? "UnsupportedAuthenticationVersion" : "PhoneAuthenticationError");
                        break;
                    }
                }
                if (root.TryGetProperty("ERR_CODE", out _) || root.TryGetProperty("ERROR_CODE", out _))
                {
                    await Progress("ProxyRejected"); break;
                }
                if (channelForPacket.Remote is null)
                {
                    channelForPacket.Remote = DeviceManagerProtocol.ValidateHandshakeAck(packet,
                        channelForPacket.Local, channelForPacket.Identity);
                    if (channelForPacket == resident)
                    {
                        report["proxyChannelEstablished"] = true;
                        await Data(resident, DeviceManagerProtocol.CreatePinNegotiation(identity.DeviceId,
                            PackageName, deviceName, "5.0.5"));
                        await Progress("PinNegotiationPending");
                    }
                    else
                    {
                        if (pake is null) throw new InvalidOperationException();
                        await Data(group, pake.CreateJoinRequest());
                        pakeStage = 1;
                        await Progress("PakeServerResponsePending");
                    }
                    continue;
                }
                if (packet.SenderChannelId != channelForPacket.Remote || packet.Type != 0)
                    throw new InvalidDataException("Unexpected channel response.");
                if (channelForPacket == group)
                {
                    if (pake is null) throw new InvalidOperationException();
                    if (pakeStage == 1)
                    {
                        await Data(group, pake.ProcessServerResponse(root));
                        pakeStage = 2;
                        await Progress("PakeServerProofPending");
                    }
                    else if (pakeStage == 2)
                    {
                        pake.VerifyServerConfirm(root);
                        report["pakeVerified"] = pake.PakeVerified;
                        await Data(group, pake.CreateBindExchangeRequest(ownSeed));
                        pakeStage = 3;
                        await Progress("BindingSignaturePending");
                    }
                    else if (pakeStage == 3)
                    {
                        var response = confirmation ?? throw new InvalidOperationException();
                        var peer = pake.ProcessBindExchangeResponse(root, response.GetProperty("DEVICEID").GetString());
                        bindingStore.Commit(new IndependentBinding(1, IndependentBindingStore.EcSpekeProtocol,
                            response.GetProperty("groupId").GetString()!, response.GetProperty("GROUPNAME").GetString()!,
                            HiChainPakeV1Client.DeviceManagerGroupOwner, identity.DeviceId, ownSeed,
                            peer.OwnPublicKey, peer.PeerAuthId, peer.PeerPublicKey, peer.PeerUserType,
                            response.GetProperty("DEVICEID").GetString()!, DateTimeOffset.UtcNow));
                        report["bindingSignatureVerified"] = pake.BindingVerified;
                        report["credentialsPersisted"] = true;
                        await Data(resident, JsonSerializer.SerializeToUtf8Bytes(new
                        {
                            ITF_VER = "1.1", MSG_TYPE = 104, REPLY = 0, isFinish = true
                        }));
                        report["finishSent"] = true;
                        report["bindingCompleted"] = true;
                        pakeStage = 4;
                        finishDrainUntil = DateTimeOffset.UtcNow.AddSeconds(3);
                        await Progress("IndependentBindingPersistedPhoneTrustUnverified");
                    }
                    else throw new InvalidDataException("Unexpected PAKE message.");
                    continue;
                }
                if (requestToken is null)
                {
                    if (!DeviceManagerProtocol.CanRequestPinConfirmation(root, out _))
                    {
                        await Progress("UnsupportedPinNegotiationResponse"); break;
                    }
                    var bindTypes = new List<int>();
                    if (root.TryGetProperty("bindTypeSize", out var count))
                    {
                        int size = count.GetInt32();
                        if (size < 0 || size > 1000) throw new InvalidDataException("Invalid bind count.");
                        for (int i = 0; i < size; i++)
                            bindTypes.Add(root.GetProperty(i.ToString(CultureInfo.InvariantCulture)).GetInt32());
                    }
                    requestToken = DeviceManagerProtocol.NewPinRequestToken();
                    await Data(resident, DeviceManagerProtocol.CreatePinConfirmationRequest(identity.DeviceId,
                        root.GetProperty("LOCALDEVICEID").GetString()!, PackageName, deviceName,
                        requestToken, bindTypes));
                    report["confirmationRequested"] = true;
                    await Progress(root.GetProperty("REPLY").GetInt32() == -20021
                        ? "RenewalConfirmationPending" : "PhoneConfirmationPending");
                    continue;
                }
                if (confirmation is null && root.GetProperty("MSG_TYPE").GetInt32() == 200)
                {
                    bool matches = root.GetProperty("TOKEN").GetString() == requestToken;
                    entry["requestTokenMatches"] = matches;
                    if (!matches || root.GetProperty("REPLY").GetInt32() != 0)
                    {
                        await Progress("PhoneConfirmationRejectedOrMismatched"); break;
                    }
                    confirmation = root.Clone();
                    pinRead = PinInput.WaitAsync(pinFile, TimeSpan.FromSeconds(100), deadline.Token);
                    await Progress("WaitingForPin");
                }
                else if (finishDrainUntil is null)
                {
                    await Progress("UnexpectedResidentMessage"); break;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { report["outcome"] = "ReceiveDeadline"; }
        catch (TimeoutException) { report["outcome"] = "ReceiveDeadline"; }
        catch (EndOfStreamException) { report["outcome"] = "PeerClosed"; }
        catch (Exception exception) when (exception is InvalidDataException or CryptographicException or JsonException or KeyNotFoundException or FormatException or InvalidOperationException)
        {
            report["outcome"] = "ProtocolOrCryptographicValidationFailed";
            report["errorType"] = exception.GetType().Name;
            report["failedPakeStage"] = pakeStage;
        }
        finally
        {
            deadline.Cancel();
            if (read is not null) { try { await read; } catch { } }
            if (pinRead is not null) { try { CryptographicOperations.ZeroMemory(await pinRead); } catch { } }
            pake?.Dispose();
            CryptographicOperations.ZeroMemory(ownSeed);
        }
        await Progress((string)report["outcome"]!);
        return report;
    }
}
