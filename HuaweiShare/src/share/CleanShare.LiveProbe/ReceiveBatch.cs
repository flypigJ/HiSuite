using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using CleanShare.Common;
using CleanShare.Dtcp;
using NearbyShare;

namespace CleanShare.LiveProbe;

public sealed record OfferedFile(string Name, long Size);

internal static class ReceiveBatch
{
    internal const long MaxBytes = 8L * 1024 * 1024 * 1024;

    internal static string Leaf(string path)
    {
        string name = Path.GetFileName(path.Replace('\\', '/'));
        if (name.Length > 220 || name.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            throw new InvalidDataException("文件名过长或含控制符。");
        return PathSafetyValidator.ValidateSafeRelativePath(name);
    }

    internal static OfferedFile FromPreview(DtcpFileItem item, bool preserveSubdirectories = false)
    {
        // Phone previews normally carry the path in slot 2. Some writers put
        // a leaf in slot 1 and a MIME type in slot 2.
        string path = item.Slot2;
        if (string.IsNullOrEmpty(path) ||
            (Path.HasExtension(item.Slot1) && !item.Slot1.Contains('/') && !Path.HasExtension(path)))
            path = item.Slot1;
        string safe = preserveSubdirectories ? IncomingOfferCodec.SafeOfferPath(path) : Leaf(path);
        return new OfferedFile(safe, item.Size);
    }

    public static async Task<bool> AskAsync(IReadOnlyList<OfferedFile> files, CancellationToken token)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected) return false;
        Console.WriteLine($"[3/4] 收到 {files.Count} 个文件，共 {files.Sum(x => x.Size):N0} 字节");
        foreach (var file in files) Console.WriteLine($"  {file.Name}  ({file.Size:N0} B)");
        while (Console.KeyAvailable) Console.ReadKey(intercept: true);
        Console.WriteLine("请核对发送请求。30 秒内按 Y 接收，其他键拒绝。");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            while (!Console.KeyAvailable) await Task.Delay(80, deadline.Token);
            deadline.Token.ThrowIfCancellationRequested();
            return Console.ReadKey(intercept: true).Key == ConsoleKey.Y;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return false; }
    }

    public static async Task<IReadOnlyList<ReceivedFileRecord>> RunTextAsync(
        DtcpCommandStream command,
        IncomingOffer offer,
        string root,
        Func<IncomingOffer, CancellationToken, Task<bool>> approve,
        Action<string, object> log,
        CancellationToken token)
    {
        await command.WriteLineAsync(DtcpProtocolConstants.PreviewOk, token);
        if (offer.Kind != IncomingOfferKind.Text || string.IsNullOrEmpty(offer.TextContent))
        {
            await command.WriteLineAsync(DtcpProtocolConstants.Reject, token);
            return [];
        }

        if (!await approve(offer, token))
        {
            await command.WriteLineAsync(DtcpProtocolConstants.Reject, token);
            log("dtcp-text-rejected", new { length = offer.TextContent.Length });
            return [];
        }

        await command.WriteLineAsync(DtcpProtocolConstants.Confirm, token);
        log("dtcp-text-confirmed", new { length = offer.TextContent.Length });

        // Drain optional FINISH from sender without failing if sender closes immediately after confirm.
        try
        {
            using var finishWait = CancellationTokenSource.CreateLinkedTokenSource(token);
            finishWait.CancelAfter(TimeSpan.FromSeconds(4));
            string? line = await command.ReadLineAsync(finishWait.Token);
            if (line?.Trim() is "FINISH" or "finish")
            {
                await command.WriteLineAsync(DtcpProtocolConstants.FinishOk, finishWait.Token);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        catch (IOException) { }

        Directory.CreateDirectory(root);
        string batch = $"Share-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";
        string targetDir = Path.Combine(root, batch);
        Directory.CreateDirectory(targetDir);
        string fileName = $"Text-{DateTime.Now:yyyyMMdd-HHmmss}.txt";
        string fullPath = Path.Combine(targetDir, fileName);
        byte[] bytes = new UTF8Encoding(false).GetBytes(offer.TextContent);
        await File.WriteAllBytesAsync(fullPath, bytes, token);
        string sha256 = Convert.ToHexString(SHA256.HashData(bytes));
        log("dtcp-text-saved", new { bytes = bytes.Length, sha256 });
        return [new ReceivedFileRecord(1, Path.Combine(batch, fileName), bytes.Length, sha256)];
    }

    public static async Task<IReadOnlyList<ReceivedFileRecord>> RunAsync(
        DtcpCommandStream command, DtcpFilePreview preview, IPAddress local, IPAddress peer, string root,
        Func<IReadOnlyList<OfferedFile>, CancellationToken, Task<bool>> approve,
        Action<string, object> log, CancellationToken token, SampleManifest? samples = null,
        Action? onAccepted = null, bool preserveSubdirectories = false,
        Action<TransferProgress>? onProgress = null, string sessionId = "0001")
    {
        await command.WriteLineAsync(DtcpProtocolConstants.PreviewOk, token);
        OfferedFile[] files;
        try
        {
            if (preview.TotalBytes > MaxBytes) throw new InvalidDataException("单批超过 8 GiB。");
            files = preview.Items.Select(x => FromPreview(x, preserveSubdirectories)).ToArray();
            Directory.CreateDirectory(root);
            var drive = new DriveInfo(Path.GetPathRoot(root)!);
            if (drive.AvailableFreeSpace < preview.TotalBytes) throw new InvalidDataException("可用空间不足。");
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or ArgumentException)
        {
            await command.WriteLineAsync(DtcpProtocolConstants.Reject, token);
            Console.WriteLine($"[拒绝] {ex.Message}");
            return [];
        }

        if (!(samples?.Matches(files) ?? await approve(files, token)))
        {
            await command.WriteLineAsync(DtcpProtocolConstants.Reject, token);
            log("dtcp-rejected", new { count = files.Length });
            Console.WriteLine("[已拒绝] 未接收文件。");
            return [];
        }

        string batch = $"Share-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";
        string stage = Path.Combine(root, $".{Guid.NewGuid():N}.partial");
        string target = Path.Combine(root, batch);
        Directory.CreateDirectory(stage);
        bool committed = false;
        long startTick = Environment.TickCount64;
        long lastProgressTick = 0;
        int lastPercent = -1;

        void EmitProgress(long written, long total, string currentItem)
        {
            if (onProgress == null) return;
            long now = Environment.TickCount64;
            int pct = total <= 0 ? 100 : (int)Math.Clamp((written * 100L) / total, 0, 100);
            if (pct != 100 && pct == lastPercent && now - lastProgressTick < 100) return;
            lastPercent = pct;
            lastProgressTick = now;
            double sec = Math.Max(0.05, (now - startTick) / 1000.0);
            onProgress(new TransferProgress(sessionId, true, written, total, written / sec, pct, currentItem));
        }

        try
        {
            await using var receiver = new CleanShareLiveDFileReceiver(
                local, peer, stage, files, log, token, preserveSubdirectories, EmitProgress);
            onAccepted?.Invoke();
            using (var negotiation = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                negotiation.CancelAfter(TimeSpan.FromSeconds(20));
                var ct = negotiation.Token;
                await command.WriteLineAsync(DtcpProtocolConstants.Confirm, ct);
                log("dtcp-confirm-sent", new { dfilePort = receiver.Port });
                string request = (await command.ReadRequiredLineAsync(ct)).Trim();
                if (request is not (DtcpProtocolConstants.DfileCreateSocketServerReq or DtcpProtocolConstants.DfileCreateSocketServerPortReq))
                    throw new InvalidDataException("未收到 DFile 建服请求。");
                await command.WriteLineAsync("Negotiate#" + receiver.Port.ToString(CultureInfo.InvariantCulture), ct);
                await command.WriteLineAsync("DfileStartServerOk", ct);
            }
            Console.WriteLine("正在接收文件…");
            using var pending = CancellationTokenSource.CreateLinkedTokenSource(token);
            var payload = receiver.AcceptAndReceiveAllAsync(pending.Token);
            var finish = ReadFinishAsync(command, pending.Token);
            try
            {
                await (await Task.WhenAny(payload, finish));
                var saved = await payload;
                samples?.Verify(saved);
                pending.CancelAfter(TimeSpan.FromSeconds(10));
                if (await finish is "FINISH" or "finish")
                    await command.WriteLineAsync(DtcpProtocolConstants.FinishOk, pending.Token);
                log("dtcp-payload-finish", new { confirmed = true });
                foreach (var file in saved)
                {
                    string path = Path.Combine(stage, file.SavedFileName);
                    string? parent = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    File.Move(path + ".partial", path);
                }
                token.ThrowIfCancellationRequested();
                Directory.Move(stage, target);
                committed = true;
                EmitProgress(preview.TotalBytes, preview.TotalBytes, saved.Count > 0 ? saved[^1].SavedFileName : "");
                Console.WriteLine($"已保存到 {target}");
                return saved.Select(x => x with { SavedFileName = Path.Combine(batch, x.SavedFileName) }).ToArray();
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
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
                await Task.WhenAll(payload, finish).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
        finally
        {
            if (!committed)
            {
                try { Directory.Delete(stage, recursive: true); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Console.Error.WriteLine($"临时目录清理失败，请检查 {stage}");
                }
            }
        }
    }

    private static async Task<string> ReadFinishAsync(DtcpCommandStream command, CancellationToken token)
    {
        while (true)
        {
            string line = (await command.ReadRequiredLineAsync(token)).Trim();
            if (line is DtcpProtocolConstants.DfileFinishOk or "FINISH" or "finish") return line;
            if (line.StartsWith("DfilePercent#", StringComparison.Ordinal) || line == DtcpProtocolConstants.DfileBatchFinishOk)
                continue;
            if (line == DtcpProtocolConstants.Cancel)
                await command.WriteLineAsync(DtcpProtocolConstants.CancelOk, token);
            throw new InvalidDataException("传输未获对端确认。");
        }
    }
}
