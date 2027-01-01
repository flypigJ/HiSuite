using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using CleanShare.Dtcp;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal static class SenderChecks
{
    public static async Task<int> RunAsync(string? samples = null)
    {
        var folder = Directory.CreateTempSubdirectory("CleanShare-Outgoing-");
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(samples == null ? 2 : 30));
        try
        {
            using var sender = RSA.Create(2048);
            using var receiver = RSA.Create(2048);
            if (samples != null)
            {
                var expected = await SampleManifest.LoadAsync(samples, deadline.Token);
                var sources = Directory.GetFiles(samples).Order(StringComparer.Ordinal).ToList();
                await ExerciseAsync(folder.FullName, sender, receiver, sources, "accept", deadline.Token, expected);
                Console.WriteLine("[PASS] 已核验本地回环样本。");
                return 0;
            }
            await CheckNegotiationAsync(sender, receiver, deadline.Token);
            Console.WriteLine("[PASS] BLE 握手及加密无线组协商（模拟对端）");
            await CheckPhoneHotspotAsync(sender, receiver, deadline.Token);
            Console.WriteLine("[PASS] 手机省略地址请求、热点占用时停止发送（模拟对端）");
            string large = Path.Combine(folder.FullName, "跨块样本.bin");
            byte[] block = new byte[1024 * 1024];
            var rng = new Random(17);
            await using (var file = File.Create(large))
            {
                for (int i = 0; i < 64; i++)
                {
                    rng.NextBytes(block);
                    await file.WriteAsync(block, deadline.Token);
                }
                await file.WriteAsync("end"u8.ToArray(), deadline.Token);
            }
            var files = new List<string> { large };
            for (int i = 0; i < 48; i++)
            {
                string path = Path.Combine(folder.FullName, $"第{i:D2}个批量测试文件.txt");
                await File.WriteAllBytesAsync(path, block[..(i * 97)], deadline.Token);
                files.Add(path);
            }

            foreach (var scenario in new[] { "changed-key", "decline", "accept" })
            {
                await ExerciseAsync(folder.FullName, sender, receiver, files, scenario, deadline.Token);
                Console.WriteLine($"[PASS] {scenario}");
            }
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        finally { folder.Delete(recursive: true); }
    }

    private static async Task CheckNegotiationAsync(RSA sender, RSA receiver, CancellationToken token)
    {
        var config = new P2pConfiguration(IPAddress.Parse("192.0.2.1"), "DIRECT-Loopback", "02:00:00:00:00:01",
            Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), 0, 3456, false);
        foreach (string mode in new[] { "role", "join", "refused", "wrong-role" })
        {
            using var peer = new KeyResponder(receiver, [2, 0, 0, 0, 0, 1]);
            Queue<Frame> toSender = new();
            bool receivedConfig = false;
            Task WriteAsync(byte[] wire, CancellationToken ct)
            {
                ct.ThrowIfCancellationRequested();
                var frame = Protocol.Read(wire, out int n);
                if (n != wire.Length) throw new InvalidDataException();
                if (frame.Type == 0)
                {
                    foreach (var response in peer.Handle(frame)) toSender.Enqueue(Protocol.Read(response, out _));
                }
                else if (frame.Type == 4)
                {
                    var resource = DataNegotiation.ReadResource(peer.DecryptChannel(frame));
                    var request = DataNegotiation.DecodeRequest(resource.Body);
                    if (resource.Command != 1 || request.RequestedChannel != 3 ||
                        WifiAbility.ReadPublic(request.Capabilities.Single().Value).Role != 1) throw new InvalidDataException();
                    var answer = mode switch
                    {
                        "join" => peer.PackChannel(33, P2pCodec.Encode(P2pCommand.RequestJoin, "")),
                        "refused" => peer.PackChannel(4, DataNegotiation.PackResource(2,
                            DataNegotiation.EncodeResponse(new(3, 2, [])))),
                        _ => peer.PackChannel(4, DataNegotiation.PackResource(2,
                            BleChannelNegotiation.Respond(request, role: mode == "role" ? (byte)2 : (byte)1)))
                    };
                    toSender.Enqueue(Protocol.Read(answer, out _));
                }
                else
                {
                    var cmd = P2pCodec.Decode(peer.DecryptChannel(frame));
                    if (frame.Type != 33 || cmd.Command != P2pCommand.SendGcInfo ||
                        P2pCodec.ParseConfiguration(cmd.Payload) != config || receivedConfig) throw new InvalidDataException();
                    receivedConfig = true;
                }
                return Task.CompletedTask;
            }
            Task<Frame> ReadAsync(CancellationToken ct) => Task.FromResult(toSender.Dequeue());
            using var session = await ShareInitiator.OpenAsync(sender, [2, 0, 0, 0, 0, 2],
                [ShareCrypto.PublicHash(receiver.ExportSubjectPublicKeyInfo())], WriteAsync, ReadAsync, token);
            try
            {
                await SenderLink.NegotiateAsync(session, config, WriteAsync, ReadAsync, token);
                if (!receivedConfig || mode is not ("join" or "role"))
                    throw new InvalidOperationException("无线协商未按对端选择发送连接参数。");
            }
            catch (ChannelRefusedException ex) when (mode == "refused" && ex.Result == 2 && !receivedConfig) { }
            catch (NotSupportedException) when (mode == "wrong-role" && !receivedConfig) { }
        }
    }

    // The phone sent field 14 without a field 7, then a four-byte
    // encrypted resource response. Use fresh test keys, never a live frame.
    private static async Task CheckPhoneHotspotAsync(RSA sender, RSA receiver, CancellationToken token)
    {
        using var peer = new KeyResponder(receiver, [2, 0, 0, 0, 0, 1]);
        var incoming = new Queue<Frame>();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        int requests = 0;
        Task WriteAsync(byte[] wire, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var frame = Protocol.Read(wire, out int length);
            if (length != wire.Length) throw new InvalidDataException();
            if (frame is { Type: 0, Flag: 1 })
            {
                if (peer.Stage != KeyExchangeStage.PublicKeyBound)
                {
                    foreach (var reply in peer.Handle(frame)) incoming.Enqueue(Protocol.Read(reply, out _));
                }
                else
                {
                    var field = Protocol.Fields(Protocol.Decrypt(frame, null)).Single();
                    if (field.Tag != 13) throw new InvalidDataException();
                    var challenge = ShareCrypto.RsaDecrypt(receiver, field.Value);
                    var encrypted = ShareCrypto.RsaEncrypt(sender.ExportSubjectPublicKeyInfo(), [.. key, .. challenge]);
                    incoming.Enqueue(Protocol.Read(Protocol.Pack(0, 1, Protocol.Tlv(14, encrypted)), out _));
                }
            }
            else
            {
                if (frame is not { Type: 4, Flag: 2 } || ++requests != 1)
                    throw new InvalidDataException("热点占用后发出了多余数据。");
                var request = DataNegotiation.ReadResource(Protocol.Decrypt(frame, key));
                if (request.Command != 1 || DataNegotiation.DecodeRequest(request.Body).RequestedChannel != 3)
                    throw new InvalidDataException();
                incoming.Enqueue(Protocol.Read(Protocol.Pack(4, 2, [0x82, 0x82, 0x83, 0x84], key), out _));
            }
            return Task.CompletedTask;
        }
        async Task<Frame> ReadAsync(CancellationToken ct)
        {
            if (incoming.Count == 0) await Task.Delay(Timeout.Infinite, ct);
            return incoming.Dequeue();
        }
        try
        {
            using var session = await ShareInitiator.OpenAsync(sender, [2, 0, 0, 0, 0, 2],
                [ShareCrypto.PublicHash(receiver.ExportSubjectPublicKeyInfo())], WriteAsync, ReadAsync, token);
            var config = new P2pConfiguration(IPAddress.Parse("192.0.2.1"), "DIRECT-Loopback", "02:00:00:00:00:01",
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), 0, 3456, false);
            await SenderLink.NegotiateAsync(session, config, WriteAsync, ReadAsync, token);
            throw new InvalidOperationException("错误接受了手机热点占用应答。");
        }
        catch (ChannelRefusedException ex) when (ex.Result == 4 && requests == 1 && incoming.Count == 0) { }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task ExerciseAsync(string root, RSA sender, RSA receiver, List<string> paths, string scenario,
        CancellationToken token, SampleManifest? expected = null)
    {
        var ip = IPAddress.Loopback;
        using var listener = new TcpListener(ip, 0);
        listener.Start();
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var peer = await listener.AcceptTcpClientAsync(token);
        peer.NoDelay = true;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var ct = stop.Token;
        using var responder = new KeyResponder(receiver, [2, 0, 0, 0, 0, 1], ShareCrypto.PublicHash(sender.ExportSubjectPublicKeyInfo()));
        await using var channels = new PeerApplicationChannels(ip, ip, TimeSpan.FromMinutes(2), ct);
        var server = new SenderChannels(peer.GetStream());
        async Task ServeChannelsAsync()
        {
            int count = 0;
            while (count < 2)
            {
                Frame frame = await server.ReadAsync(ct);
                if (frame.Type == 0)
                {
                    foreach (var response in responder.Handle(frame)) await peer.GetStream().WriteAsync(response, ct);
                    continue;
                }
                var request = SocketResource.ReadRequest(responder.DecryptTcpChannel(frame));
                var reply = channels.Open(request);
                // The phone supplies the same assigned ID for both DTCP services.
                if (scenario == "accept")
                {
                    var accepted = SocketResource.ReadResponse(reply);
                    reply = SocketResource.EncodeResponse(accepted with {
                        Channel = request with { Value1 = 0x9000a, Extension = new SocketExtension.Parameters([new Field(1, [0x82])]) }
                    });
                }
                await peer.GetStream().WriteAsync(responder.PackChannel(4, reply), ct);
                count++;
            }
        }

        async Task<IReadOnlyList<ReceivedFileRecord>> ReceiveAsync()
        {
            var cmd = new DtcpCommandStream(await channels.WaitForStreamAsync("DTCP:Cmd", ct));
            await cmd.WriteLineAsync(DtcpProtocolConstants.Version800, ct);
            if (await cmd.ReadRequiredLineAsync(ct) != DtcpProtocolConstants.Version800) throw new InvalidDataException();
            await cmd.WriteLineAsync("0001", ct);
            using var data = new DtcpWire(await channels.WaitForStreamAsync("DTCP:Data", ct));
            if (await data.ReadUtfAsync(ct) != "0001") throw new InvalidDataException();
            var offer = await data.ReadFileOfferAsync(ct);
            if (offer.OpaqueId <= 0 || offer.ShareKind != 6 || offer.Preview.Items.Count != paths.Count ||
                offer.Preview is not { Header2: "FileInfo", Header3: "{content:content}", Header4: "source" })
                throw new InvalidDataException("文件预览头不符合手机格式。");
            for (int i = 0; i < paths.Count; i++)
            {
                string name = Path.GetFileName(paths[i]);
                if (offer.Preview.Items[i] != new DtcpFileItem(name, name, name, new FileInfo(paths[i]).Length, "general.file"))
                    throw new InvalidDataException("文件预览字段与原始文件不符。");
            }
            return await ReceiveBatch.RunAsync(cmd, offer.Preview, ip, ip, root,
                (_, _) => expected == null ? Task.FromResult(scenario == "accept") :
                    throw new InvalidOperationException("验证模式不应弹出普通接收确认。"), (_, _) => { }, ct, expected);
        }

        var hash = ShareCrypto.PublicHash(receiver.ExportSubjectPublicKeyInfo());
        if (scenario == "changed-key") hash[0] ^= 1;
        var control = ServeChannelsAsync();
        var receive = ReceiveAsync();
        using var batch = new SendBatch(paths);
        var send = new SenderChannels(client.GetStream()).SendAsync(sender, [2, 0, 0, 0, 0, 2], hash, batch, ct);
        try
        {
            Task first = await Task.WhenAny(control, send);
            await first;
            if (scenario == "changed-key") throw new InvalidDataException("错误的发现摘要被接受。");
            await control;
            await (await Task.WhenAny(receive, send));
            bool sent = await send;
            var result = await receive;
            if (sent != (scenario == "accept") || result.Count != (sent ? paths.Count : 0))
                throw new InvalidDataException("发送结果与接收决定不一致。");
            foreach (var file in result)
            {
                await using var input = File.OpenRead(paths[file.FileId - 1]);
                await using var actual = File.OpenRead(Path.Combine(root, file.SavedFileName));
                var sourceHash = await SHA256.HashDataAsync(input, token);
                var savedHash = await SHA256.HashDataAsync(actual, token);
                if (input.Length != actual.Length || !sourceHash.SequenceEqual(savedHash) || file.Sha256Hex != Convert.ToHexString(savedHash))
                    throw new InvalidDataException("接收内容不一致。");
            }
            if (sent) Console.WriteLine($"files={result.Count} bytes={result.Sum(x => x.ByteLength)} largest={result.Max(x => x.ByteLength)} SHA256=OK");
        }
        catch (CryptographicException) when (scenario == "changed-key" && send.IsFaulted &&
            responder.Stage == KeyExchangeStage.PublicKeyBound) { }
        finally
        {
            stop.Cancel();
            await Task.WhenAll(control, send, receive).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }
}
