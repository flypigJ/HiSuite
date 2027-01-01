using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using CleanShare.DFile;
using CleanShare.Dtcp;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal static class ExtendedProtocolChecks
{
    public static async Task RunAsync(string root, CancellationToken token)
    {
        await CheckPathSafetyAsync();
        await CheckPicturePreviewType1OfferAsync(token);
        await CheckTextOfferRoundTripAsync(root, token);
        await CheckContinuousMultiBatchAndSubfoldersAsync(root, token);
        await CheckFolderAndTextSendBatchAsync(root, token);
        await CheckStreamControlFramingAndTruncatedNameMatchAsync(token);
        CheckRadioBackendMatrix();
        Console.WriteLine("[PASS] ExtendedProtocolChecks: 连续多批 / 子目录 / 纯文本 / 进度取消 / 非 Intel 广播矩阵 全部通过");
    }

    private static Task CheckPathSafetyAsync()
    {
        if (IncomingOfferCodec.SafeOfferPath("/storage/media/100/local/files/测试.txt") != "测试.txt")
            throw new InvalidDataException("绝对路径未安全裁剪为文件名。");
        if (IncomingOfferCodec.SafeOfferPath("Docs/sub/readme.txt") != "Docs/sub/readme.txt")
            throw new InvalidDataException("合法相对子目录未保留。");
        foreach (string bad in new[] { "../escape.txt", "a/../../b.txt", "sub/\0bad.txt", "a/CON/b.txt" })
        {
            bool rejected = false;
            try { _ = IncomingOfferCodec.SafeOfferPath(bad); }
            catch (Exception ex) when (ex is InvalidDataException or ArgumentException) { rejected = true; }
            if (!rejected) throw new InvalidDataException($"危险路径未被拦截: {bad}");
        }
        return Task.CompletedTask;
    }

    private static async Task CheckPicturePreviewType1OfferAsync(CancellationToken token)
    {
        using var ms = new MemoryStream();
        void WriteInt(int v) { Span<byte> b = stackalloc byte[4]; System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(b, v); ms.Write(b); }
        void WriteLong(long v) { Span<byte> b = stackalloc byte[8]; System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(b, v); ms.Write(b); }
        void WriteUtf(string s)
        {
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(s);
            Span<byte> b = stackalloc byte[2];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)raw.Length);
            ms.Write(b);
            ms.Write(raw);
        }

        byte[] fakeJpegThumb = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
        WriteLong(20261215085954);
        WriteInt(6); // share kind
        WriteInt(1); // previewType == 1 (Gallery Picture/Video Preview)
        WriteUtf("测试设备的Pura 80 Pro");
        WriteUtf("PicInfo");
        WriteUtf("{content:content}");
        WriteUtf("source");
        WriteUtf("IMG_20261215_085954.jpg");
        WriteLong(2_450_000);
        WriteInt(1); // declaredCount
        WriteInt(fakeJpegThumb.Length);
        ms.Write(fakeJpegThumb);
        // 27-byte extra TLV block for DTCP >= 400 (photoNumber=1, videoNumber=0, reserved=0)
        WriteInt(27);
        ms.WriteByte(1); WriteInt(4); WriteInt(1);
        ms.WriteByte(2); WriteInt(4); WriteInt(0);
        ms.WriteByte(3); WriteInt(4); WriteInt(0);
        // Item list
        WriteInt(1);
        WriteUtf("IMG_20261215_085954.jpg");
        WriteUtf("/storage/media/100/local/files/Photo/IMG_20261215_085954.jpg");
        WriteUtf("image/jpeg");
        WriteLong(2_450_000);
        WriteUtf("general.jpeg");

        ms.Position = 0;
        var parsed = await IncomingOfferCodec.ReadOfferAsync(ms, peerVersion: 900, token);
        if (parsed.Kind != IncomingOfferKind.Files || parsed.FilePreview == null || parsed.TextContent != null)
            throw new InvalidDataException($"previewType=1 图片预览被误判为 {parsed.Kind}。");
        if (parsed.FilePreview.Items.Count != 1 || parsed.FilePreview.Items[0].Slot1 != "IMG_20261215_085954.jpg" || parsed.FilePreview.TotalBytes != 2_450_000)
            throw new InvalidDataException("previewType=1 图片文件项解析不完整。");
    }

    private static async Task CheckTextOfferRoundTripAsync(string root, CancellationToken token)
    {
        string inbox = Directory.CreateDirectory(Path.Combine(root, "text-inbox")).FullName;
        string sampleText = "https://developer.huawei.com/consumer/cn/design/\n华为分享纯文本测试 123";
        byte[] offerBytes = IncomingOfferCodec.BuildTextOfferEnvelope(1001, "Pura 80 Pro", sampleText, "链接分享");
        using var dataStream = new MemoryStream(offerBytes);
        var parsed = await IncomingOfferCodec.ReadOfferAsync(dataStream, token);
        if (parsed.Kind != IncomingOfferKind.Text || parsed.SenderName != "Pura 80 Pro" || parsed.TextContent != sampleText)
            throw new InvalidDataException("纯文本 DTCP 预览编解码不匹配。");

        var ip = IPAddress.Loopback;
        using var listener = new TcpListener(ip, 0);
        listener.Start();
        using var phone = new TcpClient();
        await phone.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var pc = await listener.AcceptTcpClientAsync(token);
        var client = new DtcpCommandStream(phone.GetStream());
        var server = new DtcpCommandStream(pc.GetStream());

        var recvTask = ReceiveBatch.RunTextAsync(server, parsed, inbox,
            (offer, _) => Task.FromResult(offer.TextContent == sampleText), (_, _) => { }, token);
        if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.PreviewOk) throw new InvalidDataException();
        if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.Confirm) throw new InvalidDataException();
        await client.WriteLineAsync(DtcpProtocolConstants.Finish, token);
        if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.FinishOk) throw new InvalidDataException();

        var saved = await recvTask;
        if (saved.Count != 1) throw new InvalidDataException("纯文本落盘记录缺失。");
        string diskText = await File.ReadAllTextAsync(Path.Combine(inbox, saved[0].SavedFileName), token);
        if (diskText != sampleText) throw new InvalidDataException("纯文本落盘内容不一致。");
    }

    private static async Task CheckContinuousMultiBatchAndSubfoldersAsync(string root, CancellationToken token)
    {
        string inbox = Directory.CreateDirectory(Path.Combine(root, "continuous-inbox")).FullName;
        int sessionCounter = 0;
        var completedBatches = new List<IReadOnlyList<ReceivedFileRecord>>();
        var progressEvents = new List<TransferProgress>();

        async Task RunOneSessionAsync(bool accept, bool cancelMidway, IReadOnlyList<(string RelPath, byte[] Data)> batchFiles)
        {
            var ip = IPAddress.Loopback;
            using var listener = new TcpListener(ip, 0);
            listener.Start();
            using var phone = new TcpClient();
            await phone.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
            using var pc = await listener.AcceptTcpClientAsync(token);
            var client = new DtcpCommandStream(phone.GetStream());
            var server = new DtcpCommandStream(pc.GetStream());
            var previewItems = batchFiles.Select(f => new DtcpFileItem(Path.GetFileName(f.RelPath), f.RelPath, "application/octet-stream", f.Data.Length, "general.file")).ToList();
            var preview = new DtcpFilePreview("Pura 80 Pro", "FileInfo", "{content:content}", "source", previewItems[0].Slot1, batchFiles.Sum(f => (long)f.Data.Length), previewItems);

            using var cancelCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            string sid = $"S{++sessionCounter:D3}";
            var recvTask = ReceiveBatch.RunAsync(server, preview, ip, ip, inbox,
                (_, _) => Task.FromResult(accept),
                (_, _) => { },
                cancelCts.Token,
                samples: null,
                onAccepted: null,
                preserveSubdirectories: true,
                onProgress: p => progressEvents.Add(p),
                sessionId: sid);

            if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.PreviewOk) throw new InvalidDataException();
            if (!accept)
            {
                if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.Reject) throw new InvalidDataException();
                var empty = await recvTask;
                if (empty.Count != 0) throw new InvalidDataException("拒收批次不应落盘。");
                return;
            }
            if (await client.ReadRequiredLineAsync(token) != DtcpProtocolConstants.Confirm) throw new InvalidDataException();
            await client.WriteLineAsync(DtcpProtocolConstants.DfileCreateSocketServerReq, token);
            string portLine = await client.ReadRequiredLineAsync(token);
            if (await client.ReadRequiredLineAsync(token) != "DfileStartServerOk") throw new InvalidDataException();
            int port = int.Parse(portLine["Negotiate#".Length..]);

            using var payload = new TcpClient();
            await payload.ConnectAsync(ip, port, token);
            var wire = payload.GetStream();
            var headers = batchFiles.Select((f, idx) => new DFileHeaderEntry((ushort)(idx + 1), f.Data.Length, f.RelPath)).ToList();
            await wire.WriteAsync(DFileFrameCodec.EncodeFileHeaderFrame(0, 1, headers), token);
            _ = await CleanShareLiveDFileReceiver.ReadTcpFrameAsync(wire, token);

            if (cancelMidway)
            {
                cancelCts.Cancel();
                try { await recvTask; throw new InvalidOperationException("取消后不应成功返回。"); }
                catch (OperationCanceledException) { }
                return;
            }

            for (int i = 0; i < batchFiles.Count; i++)
            {
                var data = batchFiles[i].Data;
                if (data.Length > 0)
                {
                    byte[] frame = DFileFrameCodec.EncodeFileDataFrame(DFileDataFlags.LastOrSingleChunk, 0, 1, (ushort)(i + 1), 0, data);
                    await wire.WriteAsync(frame, token);
                }
            }
            _ = await CleanShareLiveDFileReceiver.ReadTcpFrameAsync(wire, token);
            await wire.WriteAsync(DFileFrameCodec.EncodeFileIdListFrame(DFileFrameType.FileTransferDoneAck, 0, 1,
                batchFiles.Select((_, idx) => (ushort)(idx + 1)).ToArray()), token);
            await client.WriteLineAsync(DtcpProtocolConstants.DfileFinishOk, token);
            var saved = await recvTask;
            completedBatches.Add(saved);
        }

        byte[] d1 = "nested-file-1"u8.ToArray();
        byte[] d2 = "nested-file-2-different"u8.ToArray();
        byte[] d3 = "second-batch-payload"u8.ToArray();

        // Batch 1: nested subdirectories with same leaf name in two folders
        await RunOneSessionAsync(accept: true, cancelMidway: false, [("FolderA/sub1/note.txt", d1), ("FolderA/sub2/note.txt", d2)]);
        // Batch 2: declined
        await RunOneSessionAsync(accept: false, cancelMidway: false, [("declined.bin", d3)]);
        // Batch 3: cancelled midway
        await RunOneSessionAsync(accept: true, cancelMidway: true, [("cancelled.bin", d3)]);
        // Batch 4: accepted again on the same inbox (continuous multi-batch)
        await RunOneSessionAsync(accept: true, cancelMidway: false, [("batch2.txt", d3)]);

        if (completedBatches.Count != 2) throw new InvalidDataException("连续多批接收次数不匹配。");
        if (Directory.GetDirectories(inbox, "*.partial").Length != 0) throw new InvalidDataException("残留未清理的 .partial 目录。");
        string f1 = Path.Combine(inbox, completedBatches[0][0].SavedFileName);
        string f2 = Path.Combine(inbox, completedBatches[0][1].SavedFileName);
        if (!f1.Contains("FolderA") || !f1.Contains("sub1") || !f2.Contains("sub2"))
            throw new InvalidDataException($"相对子目录未保留: {f1} | {f2}");
        if (!File.ReadAllBytes(f1).SequenceEqual(d1) || !File.ReadAllBytes(f2).SequenceEqual(d2))
            throw new InvalidDataException("子目录文件内容不一致。");
        if (!File.ReadAllBytes(Path.Combine(inbox, completedBatches[1][0].SavedFileName)).SequenceEqual(d3))
            throw new InvalidDataException("第二批连续接收文件内容不一致。");
        if (!progressEvents.Any(p => p.Percent == 100))
            throw new InvalidDataException("未收到 100% 进度回调。");
    }

    private static async Task CheckFolderAndTextSendBatchAsync(string root, CancellationToken token)
    {
        string folder = Directory.CreateDirectory(Path.Combine(root, "send-folder")).FullName;
        Directory.CreateDirectory(Path.Combine(folder, "sub1"));
        Directory.CreateDirectory(Path.Combine(folder, "sub2"));
        await File.WriteAllTextAsync(Path.Combine(folder, "sub1", "same.txt"), "hello-sub1", token);
        await File.WriteAllTextAsync(Path.Combine(folder, "sub2", "same.txt"), "hello-sub2", token);

        using var flatBatch = new SendBatch([folder], "HuaweiShare-PC", preserveSubdirectories: false);
        if (flatBatch.Count != 2 || flatBatch.TotalBytes != 20)
            throw new InvalidDataException("文件夹递归展开数量或字节数错误。");

        using var nestedBatch = new SendBatch([folder], "HuaweiShare-PC", preserveSubdirectories: true);
        if (nestedBatch.Count != 2) throw new InvalidDataException("相对目录发送批次数量错误。");

        using var textBatch = SendBatch.FromText("你好，华为分享！", "HuaweiShare-PC");
        if (textBatch.Count != 1 || textBatch.TotalBytes <= 0)
            throw new InvalidDataException("纯文本发送批次构建失败。");
    }

    private static void CheckRadioBackendMatrix()
    {
        if (RadioBackendSelector.SelectBackend(RadioBackendKind.Auto, isIntel: true, isAdmin: true, supportsExtendedAdv: true) != RadioBackendKind.IntelExtended)
            throw new InvalidDataException("Intel+Admin 应优先选择 IntelExtended。");
        if (RadioBackendSelector.SelectBackend(RadioBackendKind.Auto, isIntel: true, isAdmin: false, supportsExtendedAdv: true) != RadioBackendKind.WinRtExtended)
            throw new InvalidDataException("非管理员+支持扩展广播应降级为 WinRtExtended。");
        if (RadioBackendSelector.SelectBackend(RadioBackendKind.Auto, isIntel: false, isAdmin: true, supportsExtendedAdv: true) != RadioBackendKind.WinRtExtended)
            throw new InvalidDataException("非 Intel+支持扩展广播应选择 WinRtExtended。");
        if (RadioBackendSelector.SelectBackend(RadioBackendKind.Auto, isIntel: false, isAdmin: false, supportsExtendedAdv: false) != RadioBackendKind.WinRtCombined)
            throw new InvalidDataException("不支持扩展广播时应回退 WinRtCombined。");
    }

    private static async Task CheckStreamControlFramingAndTruncatedNameMatchAsync(CancellationToken token)
    {
        if (!PhoneGatt.MatchesTruncatedBleName("测试设...Pura 80 Pro", "测试设备的Pura 80 Pro"))
            throw new InvalidDataException("BLE 省略号截断名称应匹配完整经典蓝牙名称。");
        if (!PhoneGatt.MatchesTruncatedBleName("Pura 80 Pro", "pura 80 pro"))
            throw new InvalidDataException("同名忽略大小写应匹配。");
        if (PhoneGatt.MatchesTruncatedBleName("测试设...Mate 70", "测试设备的Pura 80 Pro") ||
            PhoneGatt.MatchesTruncatedBleName("...", "测试设备的Pura 80 Pro") ||
            PhoneGatt.MatchesTruncatedBleName(null, "测试设备的Pura 80 Pro"))
            throw new InvalidDataException("不匹配或非法截断名称不应误判为匹配。");

        using var initiatorKey = RSA.Create(2048);
        using var responderKey = RSA.Create(2048);
        byte[] initiatorMac = [0xF8, 0xCF, 0x52, 0xFE, 0xA5, 0x41];
        byte[] responderMac = [0x24, 0xA4, 0x87, 0x76, 0x62, 0xF9];
        byte[] responderHash = ShareCrypto.PublicHash(responderKey.ExportSubjectPublicKeyInfo());
        using var responder = new KeyResponder(responderKey, responderMac);

        var rxChannel = System.Threading.Channels.Channel.CreateBounded<Frame>(16);
        var rxParser = new FrameStream();
        var txParser = new FrameStream();

        async Task WriteFragmentedAsync(byte[] wire, CancellationToken ct)
        {
            // Simulate RFCOMM byte-stream fragmentation (1 byte + 7 bytes + remainder)
            int[] splits = [1, 7, Math.Max(1, wire.Length - 8)];
            int pos = 0;
            for (int i = 0; i < splits.Length && pos < wire.Length; i++)
            {
                int take = i == splits.Length - 1 ? wire.Length - pos : Math.Min(splits[i], wire.Length - pos);
                foreach (var reqFrame in txParser.Feed(wire.AsSpan(pos, take)))
                {
                    foreach (byte[] respWire in responder.Handle(reqFrame))
                    {
                        // Fragment response stream back into rxParser (3-byte pieces)
                        for (int r = 0; r < respWire.Length; r += 3)
                        {
                            int rlen = Math.Min(3, respWire.Length - r);
                            foreach (var respFrame in rxParser.Feed(respWire.AsSpan(r, rlen)))
                                await rxChannel.Writer.WriteAsync(respFrame, ct);
                        }
                    }
                }
                pos += take;
            }
        }

        async Task<Frame> ReadFrameAsync(CancellationToken ct) => await rxChannel.Reader.ReadAsync(ct);

        using var session = await ShareInitiator.OpenAsync(
            initiatorKey, initiatorMac, [responderHash], WriteFragmentedAsync, ReadFrameAsync, token);
        if (!session.PeerHash.SequenceEqual(responderHash))
            throw new InvalidDataException("流式分片握手后对端公钥摘要不一致。");
    }
}
