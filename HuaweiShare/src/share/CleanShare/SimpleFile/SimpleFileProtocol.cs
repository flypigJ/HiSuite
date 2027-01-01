using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CleanShare.Common;

namespace CleanShare.SimpleFile;

/// <summary>
/// Wire tag constants and limits for the single-stream TCP SimpleFile protocol.
/// </summary>
public static class SimpleFileConstants
{
    public const ushort SupportedProtocolVersion = 1;
    public const int MaxChallengeByteLength = 4096;
    public const int BatchSummaryHeaderLength = 14;

    public const byte TagFileCount = 0x01;
    public const byte TagTotalFileSize = 0x02;
    public const byte TagFileName = 0x10;
    public const byte TagFileData = 0x11;
}

public sealed class SimpleFileSendItem
{
    public string RelativeFileName { get; }
    public string SourceFilePath { get; }
    public long FileSize { get; }

    public SimpleFileSendItem(string relativeFileName, string sourceFilePath)
    {
        RelativeFileName = PathSafetyValidator.ValidateSafeRelativePath(relativeFileName);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceFilePath);
        FileInfo info = new(sourceFilePath);
        if (!info.Exists)
        {
            throw new FileNotFoundException($"Source file not found: '{sourceFilePath}'.", sourceFilePath);
        }

        SourceFilePath = info.FullName;
        FileSize = info.Length;
    }
}

public sealed record SimpleFileReceivedItem(
    string RelativeFileName,
    string DestinationFullPath,
    long FileSize);

public sealed record SimpleFileTransferResult(
    ushort NegotiatedVersion,
    int FileCount,
    long TotalBytes,
    IReadOnlyList<SimpleFileReceivedItem> ReceivedFiles);

/// <summary>
/// Loopback single-stream TCP SimpleFile receiver (127.0.0.1).
/// </summary>
public sealed class SimpleFileServer : IAsyncDisposable
{
    private const int StreamBufferSize = 65536;
    private readonly TcpListener _listener;
    private readonly string _destinationRoot;
    private readonly byte[] _expectedChallengeBytes;

    public int Port { get; }

    public SimpleFileServer(string destinationRoot, string expectedChallenge)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        ArgumentNullException.ThrowIfNull(expectedChallenge);

        byte[] utf8Challenge = Encoding.UTF8.GetBytes(expectedChallenge);
        if (utf8Challenge.Length > SimpleFileConstants.MaxChallengeByteLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedChallenge),
                $"Challenge exceeds {SimpleFileConstants.MaxChallengeByteLength} UTF-8 bytes.");
        }

        _destinationRoot = Path.GetFullPath(destinationRoot);
        Directory.CreateDirectory(_destinationRoot);
        _expectedChallengeBytes = utf8Challenge;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(1);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
    }

    public async Task<SimpleFileTransferResult> AcceptAndReceiveAsync(CancellationToken cancellationToken = default)
    {
        using TcpClient client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
        client.NoDelay = true;
        using NetworkStream stream = client.GetStream();

        // 1. Version negotiation (BE16 clamped <= 1)
        byte[] versionBuf = new byte[2];
        await stream.ReadExactlyAsync(versionBuf, cancellationToken).ConfigureAwait(false);
        ushort requestedVersion = BinaryPrimitives.ReadUInt16BigEndian(versionBuf);
        if (requestedVersion == 0)
        {
            throw new InvalidDataException("SimpleFile requestedVersion must be >= 1.");
        }

        ushort negotiatedVersion = Math.Min(requestedVersion, SimpleFileConstants.SupportedProtocolVersion);
        BinaryPrimitives.WriteUInt16BigEndian(versionBuf, negotiatedVersion);
        await stream.WriteAsync(versionBuf, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        // 2. Challenge verification using constant-time CryptographicOperations.FixedTimeEquals
        byte[] challengeLenBuf = new byte[2];
        await stream.ReadExactlyAsync(challengeLenBuf, cancellationToken).ConfigureAwait(false);
        ushort challengeByteLen = BinaryPrimitives.ReadUInt16BigEndian(challengeLenBuf);
        if (challengeByteLen > SimpleFileConstants.MaxChallengeByteLength)
        {
            client.Close();
            throw new InvalidDataException(
                $"SimpleFile challenge length {challengeByteLen} exceeds maximum {SimpleFileConstants.MaxChallengeByteLength}.");
        }

        byte[] receivedChallenge = challengeByteLen == 0 ? [] : new byte[challengeByteLen];
        if (challengeByteLen > 0)
        {
            await stream.ReadExactlyAsync(receivedChallenge, cancellationToken).ConfigureAwait(false);
        }

        if (!CryptographicOperations.FixedTimeEquals(receivedChallenge, _expectedChallengeBytes))
        {
            client.Close();
            throw new CryptographicException("SimpleFile challenge token verification failed.");
        }

        // 3. 14-byte batch summary header: [0x01][BE32 fileCount][0x02][BE64 totalBytes]
        byte[] summaryHeader = new byte[SimpleFileConstants.BatchSummaryHeaderLength];
        await stream.ReadExactlyAsync(summaryHeader, cancellationToken).ConfigureAwait(false);

        if (summaryHeader[0] != SimpleFileConstants.TagFileCount)
        {
            throw new InvalidDataException($"Expected TagFileCount (0x01), got 0x{summaryHeader[0]:X2}.");
        }

        int fileCount = BinaryPrimitives.ReadInt32BigEndian(summaryHeader.AsSpan(1, 4));
        if (fileCount is < 0 or > 100_000)
        {
            throw new InvalidDataException($"Invalid SimpleFile fileCount {fileCount}.");
        }

        if (summaryHeader[5] != SimpleFileConstants.TagTotalFileSize)
        {
            throw new InvalidDataException($"Expected TagTotalFileSize (0x02), got 0x{summaryHeader[5]:X2}.");
        }

        long declaredTotalBytes = BinaryPrimitives.ReadInt64BigEndian(summaryHeader.AsSpan(6, 8));
        if (declaredTotalBytes < 0)
        {
            throw new InvalidDataException($"Invalid negative SimpleFile totalBytes {declaredTotalBytes}.");
        }

        // 4. Sequential per-file metadata and raw stream transfer
        List<SimpleFileReceivedItem> receivedFiles = new(fileCount);
        byte[] nameHeader = new byte[3];
        byte[] dataHeader = new byte[9];
        byte[] copyBuffer = new byte[StreamBufferSize];
        long accumulatedBytes = 0;

        for (int i = 0; i < fileCount; i++)
        {
            await stream.ReadExactlyAsync(nameHeader, cancellationToken).ConfigureAwait(false);
            if (nameHeader[0] != SimpleFileConstants.TagFileName)
            {
                throw new InvalidDataException($"Expected TagFileName (0x10), got 0x{nameHeader[0]:X2}.");
            }

            ushort nameByteLen = BinaryPrimitives.ReadUInt16BigEndian(nameHeader.AsSpan(1, 2));
            if (nameByteLen == 0)
            {
                throw new InvalidDataException("SimpleFile nameByteLen must be > 0.");
            }

            byte[] nameBytes = new byte[nameByteLen];
            await stream.ReadExactlyAsync(nameBytes, cancellationToken).ConfigureAwait(false);
            string rawRelativeName = Encoding.UTF8.GetString(nameBytes);
            string safeRelativeName = PathSafetyValidator.ValidateSafeRelativePath(rawRelativeName);
            string destFullPath = PathSafetyValidator.ResolveSafeDestinationPath(_destinationRoot, safeRelativeName);

            await stream.ReadExactlyAsync(dataHeader, cancellationToken).ConfigureAwait(false);
            if (dataHeader[0] != SimpleFileConstants.TagFileData)
            {
                throw new InvalidDataException($"Expected TagFileData (0x11), got 0x{dataHeader[0]:X2}.");
            }

            long fileSize = BinaryPrimitives.ReadInt64BigEndian(dataHeader.AsSpan(1, 8));
            if (fileSize < 0)
            {
                throw new InvalidDataException($"Negative SimpleFile fileSize {fileSize} for '{safeRelativeName}'.");
            }

            accumulatedBytes = checked(accumulatedBytes + fileSize);
            if (accumulatedBytes > declaredTotalBytes)
            {
                throw new InvalidDataException(
                    $"Accumulated file sizes ({accumulatedBytes}) exceeded batch header totalBytes ({declaredTotalBytes}).");
            }

            string? parentDir = Path.GetDirectoryName(destFullPath);
            if (!string.IsNullOrEmpty(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            using (FileStream fs = new(destFullPath, FileMode.Create, FileAccess.Write, FileShare.None, StreamBufferSize, useAsync: true))
            {
                long remaining = fileSize;
                while (remaining > 0)
                {
                    int toRead = (int)Math.Min(copyBuffer.Length, remaining);
                    await stream.ReadExactlyAsync(copyBuffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                    await fs.WriteAsync(copyBuffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                    remaining -= toRead;
                }

                await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            receivedFiles.Add(new SimpleFileReceivedItem(safeRelativeName, destFullPath, fileSize));
        }

        if (accumulatedBytes != declaredTotalBytes)
        {
            throw new InvalidDataException(
                $"SimpleFile batch size mismatch: sum of file sizes ({accumulatedBytes}) != declared totalBytes ({declaredTotalBytes}).");
        }

        return new SimpleFileTransferResult(negotiatedVersion, fileCount, declaredTotalBytes, receivedFiles);
    }

    public ValueTask DisposeAsync()
    {
        _listener.Stop();
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Loopback single-stream TCP SimpleFile sender (127.0.0.1).
/// </summary>
public sealed class SimpleFileClient
{
    private const int StreamBufferSize = 65536;

    public ushort RequestedVersion { get; }

    public SimpleFileClient(ushort requestedVersion = SimpleFileConstants.SupportedProtocolVersion)
    {
        if (requestedVersion == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(requestedVersion), "Requested version must be >= 1.");
        }

        RequestedVersion = requestedVersion;
    }

    public async Task<ushort> SendFilesAsync(
        int port,
        string challenge,
        IReadOnlyList<SimpleFileSendItem> files,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        ArgumentNullException.ThrowIfNull(files);

        byte[] challengeBytes = Encoding.UTF8.GetBytes(challenge);
        if (challengeBytes.Length > SimpleFileConstants.MaxChallengeByteLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(challenge),
                $"Challenge exceeds {SimpleFileConstants.MaxChallengeByteLength} UTF-8 bytes.");
        }

        long totalBytes = 0;
        foreach (SimpleFileSendItem item in files)
        {
            totalBytes = checked(totalBytes + item.FileSize);
        }

        using TcpClient client = new();
        client.NoDelay = true;
        await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
        using NetworkStream stream = client.GetStream();

        // 1. Version exchange
        byte[] versionBuf = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(versionBuf, RequestedVersion);
        await stream.WriteAsync(versionBuf, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        await stream.ReadExactlyAsync(versionBuf, cancellationToken).ConfigureAwait(false);
        ushort negotiatedVersion = BinaryPrimitives.ReadUInt16BigEndian(versionBuf);
        if (negotiatedVersion is 0 or > SimpleFileConstants.SupportedProtocolVersion)
        {
            throw new InvalidDataException($"Server returned invalid SimpleFile version {negotiatedVersion}.");
        }

        // 2. Challenge packet
        byte[] challengePacket = new byte[2 + challengeBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(challengePacket.AsSpan(0, 2), (ushort)challengeBytes.Length);
        challengeBytes.CopyTo(challengePacket.AsSpan(2));
        await stream.WriteAsync(challengePacket, cancellationToken).ConfigureAwait(false);

        // 3. 14-byte batch summary header
        byte[] batchSummary = new byte[SimpleFileConstants.BatchSummaryHeaderLength];
        batchSummary[0] = SimpleFileConstants.TagFileCount;
        BinaryPrimitives.WriteInt32BigEndian(batchSummary.AsSpan(1, 4), files.Count);
        batchSummary[5] = SimpleFileConstants.TagTotalFileSize;
        BinaryPrimitives.WriteInt64BigEndian(batchSummary.AsSpan(6, 8), totalBytes);
        await stream.WriteAsync(batchSummary, cancellationToken).ConfigureAwait(false);

        // 4. Per-file metadata & streaming body
        byte[] copyBuffer = new byte[StreamBufferSize];
        byte[] dataHeader = new byte[9];
        dataHeader[0] = SimpleFileConstants.TagFileData;

        foreach (SimpleFileSendItem item in files)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(item.RelativeFileName);
            if (nameBytes.Length is 0 or > ushort.MaxValue)
            {
                throw new InvalidOperationException("Invalid UTF-8 file name byte length.");
            }

            byte[] nameHeader = new byte[3 + nameBytes.Length];
            nameHeader[0] = SimpleFileConstants.TagFileName;
            BinaryPrimitives.WriteUInt16BigEndian(nameHeader.AsSpan(1, 2), (ushort)nameBytes.Length);
            nameBytes.CopyTo(nameHeader.AsSpan(3));
            await stream.WriteAsync(nameHeader, cancellationToken).ConfigureAwait(false);

            BinaryPrimitives.WriteInt64BigEndian(dataHeader.AsSpan(1, 8), item.FileSize);
            await stream.WriteAsync(dataHeader, cancellationToken).ConfigureAwait(false);

            if (item.FileSize > 0)
            {
                using FileStream fs = new(item.SourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, StreamBufferSize, useAsync: true);
                long remaining = item.FileSize;
                while (remaining > 0)
                {
                    int chunk = (int)Math.Min(copyBuffer.Length, remaining);
                    await fs.ReadExactlyAsync(copyBuffer.AsMemory(0, chunk), cancellationToken).ConfigureAwait(false);
                    await stream.WriteAsync(copyBuffer.AsMemory(0, chunk), cancellationToken).ConfigureAwait(false);
                    remaining -= chunk;
                }
            }
        }

        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        return negotiatedVersion;
    }
}
