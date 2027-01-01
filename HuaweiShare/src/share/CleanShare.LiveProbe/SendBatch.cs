using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CleanShare.DFile;
using CleanShare.Dtcp;
using NearbyShare;

namespace CleanShare.LiveProbe;

// The caller supplies DTCP channels from one authenticated Nearby session.
// Do not take the destination host from preview text or from a command line.
internal sealed class SendBatch : IDisposable
{
    private readonly List<Stream> files = [];
    private readonly List<DtcpFileItem> manifest = [];
    private readonly byte[] preview;
    internal int Count => manifest.Count;
    internal long TotalBytes { get; }
    internal string? TextContent { get; }
    internal IReadOnlyList<DtcpFileItem> Manifest => manifest;

    private SendBatch(List<Stream> streams, List<DtcpFileItem> items, long totalBytes, string senderName, string? textContent)
    {
        files = streams;
        manifest = items;
        TotalBytes = totalBytes;
        TextContent = textContent;
        preview = DtcpPreview.WriteFileBody(new(senderName, "FileInfo", "{content:content}", "source",
            manifest[0].Slot1, TotalBytes, manifest));
    }

    // Pin the actual sources before discovery; a slow connection must not
    // turn the preview into a promise about a different file at the same path.
    public SendBatch(IReadOnlyList<string> paths, string senderName = "Independent-PC", bool preserveSubdirectories = false)
    {
        if (paths.Count == 0) throw new ArgumentException("至少需要选择一个文件或文件夹。");
        var expanded = ExpandPaths(paths, preserveSubdirectories);
        if (expanded.Count is < 1 or > 1000) throw new ArgumentException("文件数需在 1 到 1000 之间。");

        var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var (fullPath, relPath) in expanded)
            {
                string wireName = preserveSubdirectories
                    ? IncomingOfferCodec.SafeOfferPath(relPath)
                    : DisambiguateName(usedNames, relPath);
                if (preserveSubdirectories && !usedNames.Add(wireName))
                    throw new InvalidDataException("所选的多个文件路径重复，请分批发送。");

                var source = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
                files.Add(source);
                TotalBytes = checked(TotalBytes + source.Length);
                if (TotalBytes > ReceiveBatch.MaxBytes) throw new InvalidDataException("超过单批大小限制（8 GiB）。");
                string displayName = Path.GetFileName(wireName.Replace('\\', '/'));
                manifest.Add(new(displayName, wireName, displayName, source.Length, "general.file"));
            }
            preview = DtcpPreview.WriteFileBody(new(senderName, "FileInfo", "{content:content}", "source",
                manifest[0].Slot1, TotalBytes, manifest));
        }
        catch { Dispose(); throw; }
    }

    public static SendBatch FromText(string text, string senderName = "Independent-PC", string? fileName = null)
    {
        if (string.IsNullOrEmpty(text))
            throw new ArgumentException("发送的文本不能为空。", nameof(text));
        byte[] utf8 = new UTF8Encoding(false).GetBytes(text);
        if (utf8.Length > 10 * 1024 * 1024)
            throw new ArgumentException("文本内容过大（上限 10 MiB）。", nameof(text));
        string safeName = ReceiveBatch.Leaf(string.IsNullOrWhiteSpace(fileName)
            ? $"分享文本-{DateTime.Now:yyyyMMdd-HHmmss}.txt"
            : fileName);
        var stream = new MemoryStream(utf8, writable: false);
        var items = new List<DtcpFileItem> { new(safeName, safeName, safeName, utf8.Length, "general.plain-text") };
        return new SendBatch([stream], items, utf8.Length, senderName, text);
    }

    private static List<(string FullPath, string RelativePath)> ExpandPaths(IReadOnlyList<string> paths, bool preserveSubdirectories)
    {
        var result = new List<(string, string)>();
        bool anyDirectory = paths.Any(Directory.Exists);
        foreach (string raw in paths)
        {
            string full = Path.GetFullPath(raw.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (File.Exists(full))
            {
                var fi = new FileInfo(full);
                if (fi.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                result.Add((full, fi.Name));
            }
            else if (Directory.Exists(full))
            {
                var rootDir = new DirectoryInfo(full);
                if (rootDir.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                string topName = rootDir.Name;
                var stack = new Stack<DirectoryInfo>();
                stack.Push(rootDir);
                while (stack.Count > 0)
                {
                    var current = stack.Pop();
                    foreach (var sub in current.EnumerateDirectories().OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        if (!sub.Attributes.HasFlag(FileAttributes.ReparsePoint)) stack.Push(sub);
                    }
                    foreach (var file in current.EnumerateFiles().OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        if (file.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                        string rel = Path.GetRelativePath(rootDir.FullName, file.FullName).Replace('\\', '/');
                        string combined = $"{topName}/{rel}";
                        result.Add((file.FullName, combined));
                        if (result.Count > 1000)
                            throw new InvalidDataException("单批文件总数超过 1000 个上限。");
                    }
                }
            }
            else
            {
                throw new FileNotFoundException("找不到待发送的文件或文件夹。", full);
            }
        }

        if (!anyDirectory && !preserveSubdirectories)
        {
            // Preserve exact original duplicate check when user passes flat duplicate files directly
            var flatCheck = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (_, rel) in result)
            {
                string leaf = ReceiveBatch.Leaf(rel);
                if (!flatCheck.Add(leaf))
                    throw new InvalidDataException("所选的多个文件同名，请分批发送。");
            }
        }

        return result;
    }

    private static string DisambiguateName(HashSet<string> used, string relPath)
    {
        string leaf = ReceiveBatch.Leaf(relPath);
        if (used.Add(leaf)) return leaf;

        string flattened = ReceiveBatch.Leaf(relPath.Replace('/', '_').Replace('\\', '_'));
        if (used.Add(flattened)) return flattened;

        string stem = Path.GetFileNameWithoutExtension(leaf);
        string ext = Path.GetExtension(leaf);
        for (int n = 2; n <= 1001; n++)
        {
            string candidate = ReceiveBatch.Leaf($"{stem} ({n}){ext}");
            if (used.Add(candidate)) return candidate;
        }
        throw new InvalidDataException("无法为同名文件生成唯一名称。");
    }

    public void Dispose()
    {
        foreach (var source in files) source.Dispose();
    }

    internal async Task<bool> RunAsync(NetworkStream control, Func<CancellationToken, Task<NetworkStream>> openData,
        CancellationToken cancellationToken, Action<TransferProgress>? onProgress = null, string sessionTag = "send")
    {
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshake.CancelAfter(TimeSpan.FromSeconds(90));
        var token = handshake.Token;
        var command = new DtcpCommandStream(control);
        await command.WriteLineAsync(DtcpProtocolConstants.Version800, token);
        int version = DtcpProtocolConstants.ParseVersion(await command.ReadRequiredLineAsync(token));
        if (version < 800) throw new NotSupportedException("此发送端需要 DTCP 800 或更高版本。");
        string session = await command.ReadRequiredLineAsync(token);
        if (session.StartsWith("Session:", StringComparison.Ordinal)) session = DtcpProtocolConstants.ParseSessionId(session);
        if (session.Length is 0 or > 128 || session.Any(c => c < '!' || c > '~'))
            throw new InvalidDataException("DTCP 会话号无效。");

        await using var data = await openData(token);
        var remote = ((IPEndPoint)control.Socket.RemoteEndPoint!).Address;
        var local = ((IPEndPoint)control.Socket.LocalEndPoint!).Address;
        if (!remote.Equals(((IPEndPoint)data.Socket.RemoteEndPoint!).Address) ||
            !local.Equals(((IPEndPoint)data.Socket.LocalEndPoint!).Address))
            throw new InvalidDataException("DTCP 数据通道不属于控制会话。");

        await DtcpPreviewCodec.WriteUtfAsync(data, session, token);
        byte[] envelope = new byte[12];
        BinaryPrimitives.WriteInt64BigEndian(envelope, RandomNumberGenerator.GetInt32(1, int.MaxValue));
        BinaryPrimitives.WriteInt32BigEndian(envelope.AsSpan(8), 6);
        await data.WriteAsync(envelope, token);
        await data.WriteAsync(preview, token);
        var line = await command.ReadRequiredLineAsync(token);
        if (line == DtcpProtocolConstants.SpaceOk) line = await command.ReadRequiredLineAsync(token);
        if (line == DtcpProtocolConstants.PreviewOk)
        {
            Console.WriteLine("手机已收到文件预览，等待接收确认。");
            line = await command.ReadRequiredLineAsync(token);
        }
        else if (line == DtcpProtocolConstants.Confirm) throw new InvalidDataException("缺少 previewOK。");
        if (line is DtcpProtocolConstants.Reject or DtcpProtocolConstants.Cancel)
        {
            await command.WriteLineAsync(line == DtcpProtocolConstants.Cancel ? "cancelOK" : "rejectOK", token);
            return false;
        }
        if (line != DtcpProtocolConstants.Confirm) throw new InvalidDataException("对端未确认接收。");

        await command.WriteLineAsync(DtcpProtocolConstants.DfileCreateSocketServerPortReq, token);
        string portLine = await command.ReadRequiredLineAsync(token);
        const string prefix = "Negotiate#";
        if (!portLine.StartsWith(prefix, StringComparison.Ordinal) ||
            !ushort.TryParse(portLine.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) ||
            port < 1024 || await command.ReadRequiredLineAsync(token) != "DfileStartServerOk")
            throw new InvalidDataException("接收端未提供有效的 DFile 端口。");

        handshake.CancelAfter(Timeout.Infinite);
        using var pending = CancellationTokenSource.CreateLinkedTokenSource(token);
        var payload = SendPayloadAsync(local, new(remote, port), pending.Token, onProgress, sessionTag);
        async Task<string?> ReadControlAsync()
        {
            while (await command.ReadLineAsync(pending.Token) is { } message)
            {
                if (message.StartsWith("DfilePercent#", StringComparison.Ordinal) || message == DtcpProtocolConstants.DfileBatchFinishOk)
                    continue;
                return message;
            }
            return null;
        }
        var incoming = ReadControlAsync();
        try
        {
            if (await Task.WhenAny(payload, incoming) == incoming)
            {
                if (await incoming == DtcpProtocolConstants.Cancel)
                {
                    await command.WriteLineAsync(DtcpProtocolConstants.CancelOk, token);
                    return false;
                }
                throw new IOException("对端提前终止传输。");
            }
            await payload;
            await command.WriteLineAsync(DtcpProtocolConstants.DfileFinishOk, token);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var cancelWait = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await command.WriteLineAsync(DtcpProtocolConstants.Cancel, cancelWait.Token);
            }
            catch { }
            throw;
        }
        finally
        {
            pending.Cancel();
            await Task.WhenAll(payload, incoming).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    internal async Task SendPayloadAsync(IPAddress local, IPEndPoint remote, CancellationToken token,
        Action<TransferProgress>? onProgress = null, string sessionTag = "send")
    {
        using var udp = new UdpClient(new IPEndPoint(local, 0));
        udp.Client.ReceiveBufferSize = 2 * 1024 * 1024;
        udp.Connect(remote);
        using var tcp = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        NetworkStream? stream = null;
        async Task SendAsync(byte[] frame)
        {
            if (stream != null) await stream.WriteAsync(frame, token);
            else await udp.SendAsync(frame, token);
        }

        async Task<byte[]> ReadAsync(CancellationToken ct)
        {
            var packet = stream == null ? (await udp.ReceiveAsync(ct)).Buffer :
                await CleanShareLiveDFileReceiver.ReadTcpFrameAsync(stream, ct);
            var header = DFileFrameHeader.ReadFrom(packet);
            bool sessionFrame = header.FrameType is DFileFrameType.Setting or DFileFrameType.BackPressure
                or DFileFrameType.CongestionControl or DFileFrameType.PeerDown;
            if (header.SessionId != 0 || header.PayloadLength + DFileFrameHeader.Size != packet.Length ||
                header.TransId != (sessionFrame ? 0 : 1))
                throw new InvalidDataException($"DFile 应答事务或长度不匹配。type={header.FrameType} session={header.SessionId} trans={header.TransId} length={header.PayloadLength}/{packet.Length}");
            if (header.FrameType is DFileFrameType.PeerDown or DFileFrameType.Rst)
                throw new IOException("接收端已结束 DFile 连接。");
            return packet;
        }

        const ushort mtu = 1472;
        var settings = DFileFrameCodec.EncodeSettingFrame(new(DFileConnectionType.WlanUdp, mtu, 1, 0, 0, mtu, 12));
        BinaryPrimitives.WriteUInt16BigEndian(settings.AsSpan(8), mtu);
        BinaryPrimitives.WriteUInt16BigEndian(settings.AsSpan(10), 1);

        async Task<byte[]> AwaitFrameAsync(DFileFrameType expected,
            Func<Task>? transmit = null, Func<byte[], bool>? complete = null)
        {
            for (int attempt = 0; attempt < (stream == null ? 6 : 1); attempt++)
            {
                if (transmit != null) await transmit();
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
                wait.CancelAfter(stream == null ? 700 : 15000);
                try
                {
                    while (true)
                    {
                        byte[] packet = await ReadAsync(wait.Token);
                        var type = (DFileFrameType)packet[0];
                        if ((type == expected && (complete == null || complete(packet))) ||
                            (expected == DFileFrameType.FileTransferDone && type == DFileFrameType.FileDataAck))
                            return packet;
                    }
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            }
            throw new TimeoutException($"等待 {expected} 超时。");
        }

        byte[] reply;
        try { reply = await AwaitFrameAsync(DFileFrameType.Setting, () => SendAsync(settings)); }
        catch (Exception ex) when (ex is TimeoutException or
            SocketException { SocketErrorCode: SocketError.ConnectionRefused or SocketError.ConnectionReset })
        {
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(token);
            connect.CancelAfter(TimeSpan.FromSeconds(10));
            tcp.Client.Bind(new IPEndPoint(local, 0));
            await tcp.ConnectAsync(remote, connect.Token);
            stream = tcp.GetStream();
            reply = await AwaitFrameAsync(DFileFrameType.Setting, () => SendAsync(settings));
        }
        if (reply.Length < 12 || (reply.Length < 32 && reply.Length % 4 != 0) ||
            BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(10)) != 1)
            throw new InvalidDataException("不支持的 DFile 设置。");
        int limit = Math.Min(mtu, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(8)));
        uint frameSize = reply.Length >= 28 ? BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(24)) : 0;
        if (frameSize != 0) limit = (int)Math.Min((uint)limit, frameSize);
        if (limit < 512) throw new InvalidDataException("无效的 DFile MTU。");
        Console.WriteLine($"DFile {(stream == null ? "UDP" : "TCP")} 已协商，帧上限 {limit} 字节。");
        int stride = limit - 14;
        var entries = manifest.Select((f, n) => new DFileHeaderEntry((ushort)(n + 1), f.Size, f.Slot2)).ToArray();
        var ids = entries.Select(e => e.FileId).ToArray();
        void CheckIds(byte[] frame, DFileFrameType type, IEnumerable<ushort> expected)
        {
            if (!DFileFrameCodec.DecodeFileIdListFrame(frame, type).Order().SequenceEqual(expected))
                throw new InvalidDataException("DFile 应答清单不匹配。");
        }

        var fragments = new List<(byte[] Packet, ushort[] Ids)>();
        int index = 0;
        while (index < entries.Length)
        {
            var group = new List<DFileHeaderEntry>();
            int size = 10;
            while (index < entries.Length)
            {
                var next = entries[index];
                size += 12 + Encoding.UTF8.GetByteCount(next.FileName);
                if (size > limit) break;
                group.Add(next);
                index++;
            }
            if (group.Count == 0) throw new InvalidDataException("文件名超出协商的帧长度。");
            var header = DFileFrameCodec.EncodeFileHeaderFrame(0, 1, group);
            header[1] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(8), checked((ushort)entries.Length));
            fragments.Add((header, group.Select(x => x.FileId).ToArray()));
        }
        var pendingHeaders = ids.ToHashSet();
        async Task SendMissingHeadersAsync()
        {
            foreach (var fragment in fragments)
                if (fragment.Ids.Any(pendingHeaders.Contains)) await SendAsync(fragment.Packet);
        }
        bool HeaderListComplete(byte[] packet)
        {
            foreach (var id in DFileFrameCodec.DecodeFileIdListFrame(packet, DFileFrameType.FileHeaderConfirm))
            {
                if (id == 0 || id > entries.Length) throw new InvalidDataException("文件头应答编号超出本次清单。");
                pendingHeaders.Remove(id);
            }
            return pendingHeaders.Count == 0;
        }
        await AwaitFrameAsync(DFileFrameType.FileHeaderConfirm, SendMissingHeadersAsync, HeaderListComplete);

        byte[] buffer = new byte[stride];
        async Task SendBlockAsync(ushort id, uint block)
        {
            if (id < 1 || id > files.Count) throw new InvalidDataException("补传文件号无效。");
            var source = files[id - 1];
            long offset = (long)block * stride;
            if (offset >= source.Length) throw new InvalidDataException("补传块号超出文件。");
            int count = (int)Math.Min(stride, source.Length - offset);
            if (source.Position != offset) source.Position = offset;
            await source.ReadExactlyAsync(buffer.AsMemory(0, count), token);
            uint blocks = (uint)((source.Length + stride - 1) / stride);
            var frame = DFileFrameCodec.EncodeFileDataFrame(DFileDataFlags.ForBlock(block, blocks),
                0, 1, id, block, buffer.AsSpan(0, count));
            await SendAsync(frame);
        }

        async Task RetransmitAsync(byte[] answer)
        {
            if (answer.Length == DFileFrameHeader.Size + 6) return;
            var missing = DFileFrameCodec.DecodeFileDataAckFrame(answer).MissingBlocks;
            if (missing.Count > 64) throw new InvalidDataException("补传清单过长。");
            foreach (var block in missing) await SendBlockAsync(block.FileId, block.MissingBlockIndex);
        }

        int burst = 0;
        long sentBytes = 0;
        long startTick = Environment.TickCount64;
        long lastProgressTick = 0;
        int lastPercent = -1;
        void EmitProgress(string itemName, bool force = false)
        {
            if (onProgress == null) return;
            long now = Environment.TickCount64;
            int pct = TotalBytes <= 0 ? 100 : (int)Math.Clamp((sentBytes * 100L) / TotalBytes, 0, 100);
            if (!force && pct == lastPercent && now - lastProgressTick < 100) return;
            lastPercent = pct;
            lastProgressTick = now;
            double sec = Math.Max(0.05, (now - startTick) / 1000.0);
            onProgress(new TransferProgress(sessionTag, false, sentBytes, TotalBytes, sentBytes / sec, pct, itemName));
        }

        foreach (var item in entries)
        {
            for (uint block = 0; (long)block * stride < item.FileSize; block++)
            {
                await SendBlockAsync(item.FileId, block);
                sentBytes += Math.Min(stride, item.FileSize - (long)block * stride);
                EmitProgress(item.FileName);
                if (stream == null && sentBytes < TotalBytes && ++burst % 64 == 0)
                {
                    if (udp.Available > 0)
                    {
                        byte[] feedback = await ReadAsync(token);
                        if (feedback[0] == (byte)DFileFrameType.FileDataAck)
                            await RetransmitAsync(feedback);
                        else if (feedback[0] == (byte)DFileFrameType.FileTransferDone)
                            throw new InvalidDataException("接收端提前报告完成。");
                    }
                    await Task.Delay(1, token);
                }
            }
        }
        for (int round = 0; round < 256; round++)
        {
            var answer = await AwaitFrameAsync(DFileFrameType.FileTransferDone);
            if (answer[0] == (byte)DFileFrameType.FileTransferDone)
            {
                CheckIds(answer, DFileFrameType.FileTransferDone, ids);
                await SendAsync(DFileFrameCodec.EncodeFileIdListFrame(DFileFrameType.FileTransferDoneAck, 0, 1, ids));
                sentBytes = TotalBytes;
                EmitProgress(entries.Length > 0 ? entries[^1].FileName : "", force: true);
                return;
            }
            await RetransmitAsync(answer);
        }
        throw new IOException("DFile 补传次数超限。");
    }
}
