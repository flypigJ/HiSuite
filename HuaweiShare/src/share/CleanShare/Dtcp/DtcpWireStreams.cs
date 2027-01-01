using System.Buffers.Binary;
using System.Text;
using CleanShare.Common;

namespace CleanShare.Dtcp;

/// <summary>
/// Deterministic UTF-8 newline-delimited framing over the DTCP Command TCP stream.
/// </summary>
public sealed class DtcpCommandStream
{
    private const int MaxLineBytes = 4096;
    private readonly Stream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly byte[] _readScratch = new byte[1];

    public DtcpCommandStream(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _stream = stream;
    }

    public async Task WriteLineAsync(string message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Contains('\n') || message.Contains('\r'))
        {
            throw new ArgumentException("DTCP command line must not contain embedded CR/LF.", nameof(message));
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(message + "\n");
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _stream.WriteAsync(utf8, cancellationToken).ConfigureAwait(false);
            await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<string?> ReadLineAsync(CancellationToken cancellationToken = default)
    {
        List<byte> lineBuffer = new(64);
        while (true)
        {
            int read = await _stream.ReadAsync(_readScratch.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (lineBuffer.Count == 0)
                {
                    return null;
                }

                break;
            }

            byte b = _readScratch[0];
            if (b == (byte)'\n')
            {
                break;
            }

            lineBuffer.Add(b);
            if (lineBuffer.Count > MaxLineBytes)
            {
                throw new InvalidDataException($"DTCP command line exceeded {MaxLineBytes} bytes.");
            }
        }

        if (lineBuffer.Count > 0 && lineBuffer[^1] == (byte)'\r')
        {
            lineBuffer.RemoveAt(lineBuffer.Count - 1);
        }

        return Encoding.UTF8.GetString(lineBuffer.ToArray());
    }

    public async Task<string> ReadRequiredLineAsync(CancellationToken cancellationToken = default)
    {
        string? line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
        return line ?? throw new EndOfStreamException("DTCP command channel closed unexpectedly.");
    }
}

/// <summary>
/// Big-Endian binary and WriteUtf serializer for the DTCP Preview TCP stream.
/// </summary>
public static class DtcpPreviewCodec
{
    public static async Task WriteUtfAsync(Stream stream, string value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(value);

        byte[] utf8 = Encoding.UTF8.GetBytes(value);
        if (utf8.Length > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "WriteUtf string exceeds 65535 UTF-8 bytes.");
        }

        byte[] header = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(header, (ushort)utf8.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        if (utf8.Length > 0)
        {
            await stream.WriteAsync(utf8, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task<string> ReadUtfAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] header = new byte[2];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        ushort byteLen = BinaryPrimitives.ReadUInt16BigEndian(header);
        if (byteLen == 0)
        {
            return string.Empty;
        }

        byte[] payload = new byte[byteLen];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return Encoding.UTF8.GetString(payload);
    }

    public static async Task WriteInt32Async(Stream stream, int value, CancellationToken cancellationToken = default)
    {
        byte[] buf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(buf, value);
        await stream.WriteAsync(buf, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<int> ReadInt32Async(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] buf = new byte[4];
        await stream.ReadExactlyAsync(buf, cancellationToken).ConfigureAwait(false);
        return BinaryPrimitives.ReadInt32BigEndian(buf);
    }

    public static async Task WriteInt64Async(Stream stream, long value, CancellationToken cancellationToken = default)
    {
        byte[] buf = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(buf, value);
        await stream.WriteAsync(buf, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<long> ReadInt64Async(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] buf = new byte[8];
        await stream.ReadExactlyAsync(buf, cancellationToken).ConfigureAwait(false);
        return BinaryPrimitives.ReadInt64BigEndian(buf);
    }

    public static async Task WritePreviewBatchAsync(
        Stream stream,
        string sessionId,
        IReadOnlyList<DtcpPreviewItem> items,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(items);

        await WriteUtfAsync(stream, sessionId, cancellationToken).ConfigureAwait(false);
        await WriteInt32Async(stream, items.Count, cancellationToken).ConfigureAwait(false);

        foreach (DtcpPreviewItem item in items)
        {
            PathSafetyValidator.ValidateSafeRelativePath(item.FileName);
            if (item.FileSize < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(items), "Preview item FileSize cannot be negative.");
            }

            await WriteUtfAsync(stream, item.FileName, cancellationToken).ConfigureAwait(false);
            await WriteUtfAsync(stream, item.MimeTypeOrRelativePath, cancellationToken).ConfigureAwait(false);
            await WriteUtfAsync(stream, item.Description, cancellationToken).ConfigureAwait(false);
            await WriteInt64Async(stream, item.FileSize, cancellationToken).ConfigureAwait(false);
            await WriteUtfAsync(stream, item.ExtraTag, cancellationToken).ConfigureAwait(false);
        }

        await WriteUtfAsync(stream, DtcpProtocolConstants.PreviewEndMarker, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<(string SessionId, IReadOnlyList<DtcpPreviewItem> Items)> ReadPreviewBatchAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        string sessionId = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            throw new InvalidDataException("Preview stream session identifier must not be empty.");
        }

        int count = await ReadInt32Async(stream, cancellationToken).ConfigureAwait(false);
        if (count is < 0 or > 100_000)
        {
            throw new InvalidDataException($"Preview itemCount {count} is out of bounds.");
        }

        List<DtcpPreviewItem> items = new(count);
        for (int i = 0; i < count; i++)
        {
            string fileName = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
            PathSafetyValidator.ValidateSafeRelativePath(fileName);
            string mimeOrPath = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
            string description = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
            long fileSize = await ReadInt64Async(stream, cancellationToken).ConfigureAwait(false);
            if (fileSize < 0)
            {
                throw new InvalidDataException($"Preview item '{fileName}' has negative FileSize {fileSize}.");
            }

            string extraTag = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
            items.Add(new DtcpPreviewItem(fileName, mimeOrPath, description, fileSize, extraTag));
        }

        string endMarker = await ReadUtfAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(endMarker, DtcpProtocolConstants.PreviewEndMarker, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected preview end marker 'end', got '{endMarker}'.");
        }

        return (sessionId, items);
    }
}
