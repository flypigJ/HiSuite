using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using CleanShare.Common;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal sealed record IncomingOffer(
    long OpaqueId,
    int ShareKind,
    IncomingOfferKind Kind,
    string SenderName,
    DtcpFilePreview? FilePreview,
    string? TextContent,
    string? DisplayTitle);

internal static class IncomingOfferCodec
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private static readonly HashSet<string> ReservedWindowsNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string SafeOfferPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            throw new InvalidDataException("路径为空。");
        if (rawPath.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            throw new InvalidDataException("路径包含非法控制字符。");

        string normalized = rawPath.Replace('\\', '/');

        // Rooted paths from phone file managers (e.g. /storage/media/.../photo.jpg or C:/...)
        // are metadata only and collapse safely to their validated leaf filename.
        bool isRooted = normalized.StartsWith('/') ||
                        (normalized.Length >= 2 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':');
        if (isRooted)
            return ValidateSegment(Path.GetFileName(normalized));

        string[] segments = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
            throw new InvalidDataException("路径段为空。");

        var validated = new string[segments.Length];
        for (int i = 0; i < segments.Length; i++)
        {
            validated[i] = ValidateSegment(segments[i]);
        }

        string joined = string.Join('/', validated);
        if (joined.Length > 240)
            throw new InvalidDataException("相对路径过长。");
        return PathSafetyValidator.ValidateSafeRelativePath(joined);
    }

    private static string ValidateSegment(string segment)
    {
        if (string.IsNullOrWhiteSpace(segment) || segment is "." or ".." ||
            segment.Length > 220 ||
            segment.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ||
                             c is ':' or '*' or '?' or '"' or '<' or '>' or '|'))
            throw new InvalidDataException("文件名或目录名无效。");

        string stem = Path.GetFileNameWithoutExtension(segment).TrimEnd('.', ' ');
        if (ReservedWindowsNames.Contains(stem) || ReservedWindowsNames.Contains(segment.TrimEnd('.', ' ')))
            throw new InvalidDataException("路径包含 Windows 保留设备名。");

        return segment;
    }

    private const int MaxOfferBytes = 8 * 1024 * 1024;
    private const int MaxThumbnailBytes = 6 * 1024 * 1024;

    public static Task<IncomingOffer> ReadOfferAsync(Stream stream, CancellationToken token) =>
        ReadOfferAsync(stream, peerVersion: 800, token);

    public static async Task<IncomingOffer> ReadOfferAsync(Stream stream, int peerVersion, CancellationToken token)
    {
        long totalRead = 0;
        async Task<byte[]> ReadExactAsync(int count)
        {
            if (count < 0 || count > MaxOfferBytes - totalRead)
                throw new InvalidDataException("DTCP 预览长度无效或超出上限。");
            byte[] buf = new byte[count];
            if (count > 0)
            {
                await stream.ReadExactlyAsync(buf, token);
                totalRead += count;
            }
            return buf;
        }

        async Task<int> ReadInt32Async() => BinaryPrimitives.ReadInt32BigEndian(await ReadExactAsync(4));
        async Task<long> ReadInt64Async() => BinaryPrimitives.ReadInt64BigEndian(await ReadExactAsync(8));
        async Task<string> ReadUtfAsync()
        {
            int len = BinaryPrimitives.ReadUInt16BigEndian(await ReadExactAsync(2));
            if (len > short.MaxValue) throw new InvalidDataException("DTCP 预览文本过长。");
            byte[] raw = await ReadExactAsync(len);
            return Utf8.GetString(raw);
        }

        long opaqueId = await ReadInt64Async();
        int shareKind = await ReadInt32Async();
        int previewType = await ReadInt32Async();

        // Native ServerDataPreviewHandler always reads 4 base UTF header strings after previewType.
        string h1 = await ReadUtfAsync();
        string h2 = await ReadUtfAsync();
        string h3 = await ReadUtfAsync();
        string h4 = await ReadUtfAsync();
        string sender = string.IsNullOrWhiteSpace(h1) ? "华为设备" : h1.Trim();

        // previewType == 1: Picture/Video preview (embedded thumbnail + optional v400+ photo/video count TLVs + DFile item list)
        // previewType == 2: General File preview (DFile item list)
        if (previewType is 1 or 2)
        {
            string display = await ReadUtfAsync();
            long totalBytes = await ReadInt64Async();
            int declaredCount = await ReadInt32Async();
            if (totalBytes < 0)
                throw new InvalidDataException("文件预览总大小无效。");

            if (previewType == 1)
            {
                int thumbLen = await ReadInt32Async();
                if (thumbLen < 0 || thumbLen > MaxThumbnailBytes)
                    throw new InvalidDataException($"图片预览缩略图长度无效：{thumbLen}。");
                if (thumbLen > 0)
                    _ = await ReadExactAsync(thumbLen);

                // Huawei DTCP >= 400 appends a length-prefixed TLV block (e.g. 27 bytes: photoCount, videoCount, reserved).
                if (peerVersion >= 400)
                {
                    int extraTlvBytes = await ReadInt32Async();
                    if (extraTlvBytes < 0 || extraTlvBytes > 65536)
                        throw new InvalidDataException($"图片预览扩展元数据长度无效：{extraTlvBytes}。");
                    int remaining = extraTlvBytes;
                    while (remaining > 0)
                    {
                        byte tag = (await ReadExactAsync(1))[0];
                        if ((sbyte)tag < 0) break;
                        if (remaining < 5)
                            throw new InvalidDataException("图片预览扩展字段不完整。");
                        int valLen = await ReadInt32Async();
                        if (valLen < 0 || 5 + valLen > remaining)
                            throw new InvalidDataException($"图片预览扩展字段长度无效：{valLen}。");
                        if (valLen > 0)
                            _ = await ReadExactAsync(valLen);
                        remaining -= 5 + valLen;
                    }
                }
            }

            int itemCount = await ReadInt32Async();
            if (itemCount is < 1 or > 1000 || declaredCount != itemCount)
                throw new InvalidDataException($"DTCP 预览文件数量无效（declared={declaredCount}, count={itemCount}）。");

            var items = new List<DtcpFileItem>(itemCount);
            long sum = 0;
            for (int i = 0; i < itemCount; i++)
            {
                string s1 = await ReadUtfAsync();
                string s2 = await ReadUtfAsync();
                string s3 = await ReadUtfAsync();
                long size = await ReadInt64Async();
                string s4 = await ReadUtfAsync();
                if (size < 0)
                    throw new InvalidDataException("文件预览单项大小无效。");
                try { sum = checked(sum + size); }
                catch (OverflowException) { throw new InvalidDataException("文件总大小溢出。"); }
                items.Add(new DtcpFileItem(s1, s2, s3, size, s4));
            }

            if (sum != totalBytes)
                throw new InvalidDataException($"文件预览总大小不一致（declared={totalBytes}, sum={sum}）。");

            var preview = new DtcpFilePreview(h1, h2, h3, h4, display, totalBytes, items);
            return new IncomingOffer(opaqueId, shareKind, IncomingOfferKind.Files, sender, preview, null, display);
        }

        // previewType == 3: Plain text preview (single UTF payload + itemCount == 0)
        if (previewType == 3)
        {
            string content = await ReadUtfAsync();
            int itemCount = await ReadInt32Async();
            if (itemCount != 0)
                throw new InvalidDataException($"纯文本预览不应包含文件项（count={itemCount}）。");
            if (string.IsNullOrEmpty(content))
                throw new InvalidDataException("纯文本预览内容为空。");
            string title = !string.IsNullOrWhiteSpace(h4) && !string.Equals(h4, "source", StringComparison.OrdinalIgnoreCase)
                ? h4
                : (!string.IsNullOrWhiteSpace(h2) ? h2 : "纯文本分享");
            return new IncomingOffer(opaqueId, shareKind, IncomingOfferKind.Text, sender, null, content, title);
        }

        throw new NotSupportedException($"尚未实现 DTCP 预览类型 {previewType}");
    }

    public static byte[] BuildTextOfferEnvelope(long opaqueId, string senderName, string textContent, string title = "纯文本分享")
    {
        if (string.IsNullOrEmpty(textContent))
            throw new ArgumentException("文本内容不能为空。", nameof(textContent));

        using var ms = new MemoryStream();
        void WriteInt(int v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(b, v);
            ms.Write(b);
        }
        void WriteLong(long v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(b, v);
            ms.Write(b);
        }
        void WriteUtf(string s)
        {
            byte[] raw = Utf8.GetBytes(s);
            if (raw.Length > short.MaxValue) throw new ArgumentException("文本超出单条预览上限。");
            Span<byte> b = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)raw.Length);
            ms.Write(b);
            ms.Write(raw);
        }

        WriteLong(opaqueId);
        WriteInt(1); // text share kind
        WriteInt(3); // previewType == 3 (Text)
        WriteUtf(senderName);
        WriteUtf("TextInfo");
        WriteUtf("text/plain");
        WriteUtf(title);
        WriteUtf(textContent);
        WriteInt(0); // itemCount == 0
        return ms.ToArray();
    }
}
