using System.Net;
using System.Net.Sockets;
using CleanShare.Common;

namespace CleanShare.DFile;

/// <summary>
/// Loopback DFile receiver over reliable TCP stream transport (127.0.0.1).
/// </summary>
public sealed class DFileTcpServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly string _destinationRoot;

    public int Port { get; }
    public uint MaxDataFrameSize { get; }
    public DFileBackPressurePayload? SimulatedBackPressureOnce { get; set; }

    public DFileTcpServer(string destinationRoot, uint maxDataFrameSize = 16384)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        if (maxDataFrameSize is 0 or > DFileFrameCodec.MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDataFrameSize));
        }

        _destinationRoot = Path.GetFullPath(destinationRoot);
        Directory.CreateDirectory(_destinationRoot);
        MaxDataFrameSize = maxDataFrameSize;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(1);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
    }

    public async Task<DFileTransferSummary> AcceptAndReceiveAsync(CancellationToken cancellationToken = default)
    {
        using TcpClient client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
        client.NoDelay = true;
        using NetworkStream stream = client.GetStream();

        // 1. Exchange SETTING_FRAME (SessionId == 0, TransId == 0)
        byte[] clientSettingBytes = await ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        DFileSettingPayload clientSetting = DFileFrameCodec.DecodeSettingFrame(clientSettingBytes);
        uint negotiatedChunkSize = Math.Min(clientSetting.DataFrameSize, MaxDataFrameSize);

        DFileSettingPayload serverSetting = new(
            DFileConnectionType.Tcp,
            Mtu: 16384,
            DFileVersion: 2,
            DataFrameSize: negotiatedChunkSize);
        await stream.WriteAsync(DFileFrameCodec.EncodeSettingFrame(serverSetting), cancellationToken).ConfigureAwait(false);

        // 2. Receive FILE_HEADER_FRAME
        byte[] headerFrameBytes = await ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        (DFileFrameHeader hdrHeader, IReadOnlyList<DFileHeaderEntry> entries) =
            DFileFrameCodec.DecodeFileHeaderFrame(headerFrameBytes);

        ushort sessionId = hdrHeader.SessionId;
        ushort transId = hdrHeader.TransId;

        Dictionary<ushort, FileReceiveState> states = new(entries.Count);
        List<ushort> confirmedIds = new(entries.Count);

        try
        {
            foreach (DFileHeaderEntry entry in entries)
            {
                string destPath = PathSafetyValidator.ResolveSafeDestinationPath(_destinationRoot, entry.FileName);
                string? dir = Path.GetDirectoryName(destPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                FileStream fs = new(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true);
                uint expectedBlocks = entry.FileSize == 0
                    ? 1u
                    : (uint)((entry.FileSize + negotiatedChunkSize - 1) / negotiatedChunkSize);

                states.Add(entry.FileId, new FileReceiveState(entry, destPath, fs, expectedBlocks));
                confirmedIds.Add(entry.FileId);
            }

            // 3. Send FILE_HEADER_CONFIRM_FRAME
            byte[] confirmFrame = DFileFrameCodec.EncodeFileIdListFrame(
                DFileFrameType.FileHeaderConfirm,
                sessionId,
                transId,
                confirmedIds);
            await stream.WriteAsync(confirmFrame, cancellationToken).ConfigureAwait(false);

            bool backPressureSent = false;

            // 4. Receive FILE_DATA_FRAMEs until FILE_TRANSFER_DONE_FRAME
            while (true)
            {
                byte[] frameBytes = await ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
                DFileFrameHeader header = DFileFrameHeader.ReadFrom(frameBytes);

                if (header.FrameType == DFileFrameType.FileData)
                {
                    DFileDataFramePayload dataPayload = DFileFrameCodec.DecodeFileDataFrame(frameBytes);
                    if (!states.TryGetValue(dataPayload.FileId, out FileReceiveState? state))
                    {
                        throw new InvalidDataException($"Unknown fileId {dataPayload.FileId} in FILE_DATA_FRAME.");
                    }

                    if (dataPayload.BlockIndex >= state.ExpectedBlocks)
                    {
                        throw new InvalidDataException(
                            $"blockIndex {dataPayload.BlockIndex} out of bounds for fileId {dataPayload.FileId}.");
                    }

                    long byteOffset = (long)dataPayload.BlockIndex * negotiatedChunkSize;
                    if (byteOffset + dataPayload.Data.Length > state.Entry.FileSize)
                    {
                        throw new InvalidDataException($"FILE_DATA_FRAME exceeds declared fileSize for fileId {dataPayload.FileId}.");
                    }

                    state.Stream.Position = byteOffset;
                    if (dataPayload.Data.Length > 0)
                    {
                        await state.Stream.WriteAsync(dataPayload.Data, cancellationToken).ConfigureAwait(false);
                    }

                    if (!state.ReceivedBlocks[dataPayload.BlockIndex])
                    {
                        state.ReceivedBlocks[dataPayload.BlockIndex] = true;
                        state.ReceivedBlockCount++;
                        state.ReceivedBytes += dataPayload.Data.Length;
                    }

                    if (SimulatedBackPressureOnce is not null && !backPressureSent)
                    {
                        backPressureSent = true;
                        byte[] bpFrame = DFileFrameCodec.EncodeBackPressureFrame(sessionId, transId, SimulatedBackPressureOnce);
                        await stream.WriteAsync(bpFrame, cancellationToken).ConfigureAwait(false);
                    }

                    if (state.ReceivedBlockCount == state.ExpectedBlocks)
                    {
                        await state.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        byte[] fileSucc = DFileFrameCodec.EncodeFileIdListFrame(
                            DFileFrameType.FileIdSucc,
                            sessionId,
                            transId,
                            [state.Entry.FileId]);
                        await stream.WriteAsync(fileSucc, cancellationToken).ConfigureAwait(false);
                    }

                    continue;
                }

                if (header.FrameType == DFileFrameType.FileTransferDone)
                {
                    IReadOnlyList<ushort> doneIds = DFileFrameCodec.DecodeFileIdListFrame(frameBytes, DFileFrameType.FileTransferDone);
                    List<DFileReceivedFile> completed = new(states.Count);

                    foreach (ushort fileId in doneIds)
                    {
                        if (!states.TryGetValue(fileId, out FileReceiveState? state))
                        {
                            throw new InvalidDataException($"FILE_TRANSFER_DONE_FRAME referenced unknown fileId {fileId}.");
                        }

                        if (state.ReceivedBlockCount != state.ExpectedBlocks || state.ReceivedBytes != state.Entry.FileSize)
                        {
                            throw new InvalidDataException(
                                $"Incomplete file transfer on fileId {fileId}: got {state.ReceivedBytes}/{state.Entry.FileSize} bytes.");
                        }

                        await state.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        await state.Stream.DisposeAsync().ConfigureAwait(false);
                        state.Disposed = true;
                        completed.Add(new DFileReceivedFile(fileId, state.Entry.FileName, state.FullPath, state.Entry.FileSize));
                    }

                    byte[] doneAck = DFileFrameCodec.EncodeFileIdListFrame(
                        DFileFrameType.FileTransferDoneAck,
                        sessionId,
                        transId,
                        doneIds);
                    await stream.WriteAsync(doneAck, cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

                    return new DFileTransferSummary(DFileConnectionType.Tcp, negotiatedChunkSize, completed, 0, 0);
                }

                if (header.FrameType is DFileFrameType.Rst or DFileFrameType.PeerDown)
                {
                    throw new IOException($"Peer aborted DFile TCP session with {header.FrameType}.");
                }
            }
        }
        finally
        {
            foreach (FileReceiveState state in states.Values)
            {
                if (!state.Disposed)
                {
                    await state.Stream.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    internal static async Task<byte[]> ReadFullFrameAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] headerBuf = new byte[DFileFrameHeader.Size];
        await stream.ReadExactlyAsync(headerBuf, cancellationToken).ConfigureAwait(false);
        DFileFrameHeader header = DFileFrameHeader.ReadFrom(headerBuf);

        byte[] full = new byte[DFileFrameHeader.Size + header.PayloadLength];
        headerBuf.CopyTo(full.AsSpan(0, DFileFrameHeader.Size));
        if (header.PayloadLength > 0)
        {
            await stream.ReadExactlyAsync(full.AsMemory(DFileFrameHeader.Size, header.PayloadLength), cancellationToken)
                .ConfigureAwait(false);
        }

        return full;
    }

    public ValueTask DisposeAsync()
    {
        _listener.Stop();
        return ValueTask.CompletedTask;
    }

    private sealed class FileReceiveState(DFileHeaderEntry entry, string fullPath, FileStream stream, uint expectedBlocks)
    {
        public DFileHeaderEntry Entry { get; } = entry;
        public string FullPath { get; } = fullPath;
        public FileStream Stream { get; } = stream;
        public uint ExpectedBlocks { get; } = expectedBlocks;
        public bool[] ReceivedBlocks { get; } = new bool[expectedBlocks];
        public uint ReceivedBlockCount { get; set; }
        public long ReceivedBytes { get; set; }
        public bool Disposed { get; set; }
    }
}

/// <summary>
/// Loopback DFile sender over reliable TCP stream transport (127.0.0.1).
/// </summary>
public sealed class DFileTcpClient
{
    public uint PreferredDataFrameSize { get; }
    public ushort SessionId { get; }

    public DFileTcpClient(ushort sessionId = 1, uint preferredDataFrameSize = 16384)
    {
        if (sessionId == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sessionId), "File session ID must be >= 1.");
        }

        if (preferredDataFrameSize is 0 or > DFileFrameCodec.MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(preferredDataFrameSize));
        }

        SessionId = sessionId;
        PreferredDataFrameSize = preferredDataFrameSize;
    }

    public async Task<uint> SendFilesAsync(
        int port,
        IReadOnlyList<DFileSendItem> files,
        Action<int>? onProgressPercent = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (files.Count == 0)
        {
            throw new ArgumentException("At least one file is required.", nameof(files));
        }

        using TcpClient client = new();
        client.NoDelay = true;
        await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
        using NetworkStream stream = client.GetStream();

        // 1. Exchange SETTING_FRAME (SessionId == 0, TransId == 0)
        DFileSettingPayload localSetting = new(
            DFileConnectionType.Tcp,
            Mtu: 16384,
            DFileVersion: 2,
            DataFrameSize: PreferredDataFrameSize);
        await stream.WriteAsync(DFileFrameCodec.EncodeSettingFrame(localSetting), cancellationToken).ConfigureAwait(false);

        byte[] remoteSettingBytes = await DFileTcpServer.ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        DFileSettingPayload remoteSetting = DFileFrameCodec.DecodeSettingFrame(remoteSettingBytes);
        uint chunkSize = Math.Min(PreferredDataFrameSize, remoteSetting.DataFrameSize);

        // 2. Send FILE_HEADER_FRAME
        const ushort transId = 1;
        List<DFileHeaderEntry> headerEntries = new(files.Count);
        List<ushort> allFileIds = new(files.Count);
        long totalBytes = 0;

        for (int i = 0; i < files.Count; i++)
        {
            ushort fileId = checked((ushort)(i + 1));
            headerEntries.Add(new DFileHeaderEntry(fileId, files[i].FileSize, files[i].RelativeFileName));
            allFileIds.Add(fileId);
            totalBytes = checked(totalBytes + files[i].FileSize);
        }

        byte[] headerFrame = DFileFrameCodec.EncodeFileHeaderFrame(SessionId, transId, headerEntries);
        await stream.WriteAsync(headerFrame, cancellationToken).ConfigureAwait(false);

        // 3. Receive FILE_HEADER_CONFIRM_FRAME
        byte[] confirmBytes = await DFileTcpServer.ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ushort> confirmed = DFileFrameCodec.DecodeFileIdListFrame(confirmBytes, DFileFrameType.FileHeaderConfirm);
        if (confirmed.Count != files.Count)
        {
            throw new InvalidDataException($"Server confirmed {confirmed.Count}/{files.Count} files.");
        }

        // 4. Stream FILE_DATA_FRAMEs
        byte[] readBuffer = new byte[chunkSize];
        long sentBytes = 0;
        int lastPercent = -1;

        for (int i = 0; i < files.Count; i++)
        {
            ushort fileId = allFileIds[i];
            DFileSendItem item = files[i];

            if (item.FileSize == 0)
            {
                byte[] emptyDataFrame = DFileFrameCodec.EncodeFileDataFrame(
                    DFileDataFlags.LastOrSingleChunk,
                    SessionId,
                    transId,
                    fileId,
                    blockIndex: 0,
                    ReadOnlySpan<byte>.Empty);
                await stream.WriteAsync(emptyDataFrame, cancellationToken).ConfigureAwait(false);
                await DrainOptionalInboundControlFramesAsync(stream, cancellationToken).ConfigureAwait(false);
                continue;
            }

            uint totalBlocks = (uint)((item.FileSize + chunkSize - 1) / chunkSize);
            using FileStream fs = new(item.SourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
            for (uint blockIndex = 0; blockIndex < totalBlocks; blockIndex++)
            {
                int expectedLen = (int)Math.Min(chunkSize, item.FileSize - (long)blockIndex * chunkSize);
                await fs.ReadExactlyAsync(readBuffer.AsMemory(0, expectedLen), cancellationToken).ConfigureAwait(false);

                byte flags = DFileDataFlags.ForBlock(blockIndex, totalBlocks);
                byte[] dataFrame = DFileFrameCodec.EncodeFileDataFrame(
                    flags,
                    SessionId,
                    transId,
                    fileId,
                    blockIndex,
                    readBuffer.AsSpan(0, expectedLen));

                await stream.WriteAsync(dataFrame, cancellationToken).ConfigureAwait(false);
                sentBytes += expectedLen;

                if (totalBytes > 0 && onProgressPercent is not null)
                {
                    int pct = (int)(sentBytes * 100 / totalBytes);
                    if (pct != lastPercent)
                    {
                        lastPercent = pct;
                        onProgressPercent(pct);
                    }
                }

                await DrainOptionalInboundControlFramesAsync(stream, cancellationToken).ConfigureAwait(false);
            }
        }

        if (totalBytes == 0)
        {
            onProgressPercent?.Invoke(100);
        }

        // 5. Send FILE_TRANSFER_DONE_FRAME and await FILE_TRANSFER_DONE_ACK_FRAME
        byte[] doneFrame = DFileFrameCodec.EncodeFileIdListFrame(
            DFileFrameType.FileTransferDone,
            SessionId,
            transId,
            allFileIds);
        await stream.WriteAsync(doneFrame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        while (true)
        {
            byte[] replyBytes = await DFileTcpServer.ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
            DFileFrameHeader replyHeader = DFileFrameHeader.ReadFrom(replyBytes);

            if (replyHeader.FrameType == DFileFrameType.BackPressure)
            {
                DFileBackPressurePayload bp = DFileFrameCodec.DecodeBackPressureFrame(replyBytes);
                if (bp.StopSendPeriodMs > 0)
                {
                    await Task.Delay((int)Math.Min(bp.StopSendPeriodMs, 500), cancellationToken).ConfigureAwait(false);
                }
                continue;
            }

            if (replyHeader.FrameType == DFileFrameType.FileIdSucc)
            {
                continue;
            }

            if (replyHeader.FrameType == DFileFrameType.FileTransferDoneAck)
            {
                IReadOnlyList<ushort> acked = DFileFrameCodec.DecodeFileIdListFrame(replyBytes, DFileFrameType.FileTransferDoneAck);
                if (acked.Count != allFileIds.Count)
                {
                    throw new InvalidDataException("FILE_TRANSFER_DONE_ACK_FRAME count mismatch.");
                }

                return chunkSize;
            }

            throw new InvalidDataException($"Unexpected DFile TCP frame while awaiting DONE_ACK: {replyHeader.FrameType}.");
        }
    }

    private static async Task DrainOptionalInboundControlFramesAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        while (stream.DataAvailable)
        {
            byte[] ctrlBytes = await DFileTcpServer.ReadFullFrameAsync(stream, cancellationToken).ConfigureAwait(false);
            DFileFrameHeader hdr = DFileFrameHeader.ReadFrom(ctrlBytes);
            if (hdr.FrameType == DFileFrameType.BackPressure)
            {
                DFileBackPressurePayload bp = DFileFrameCodec.DecodeBackPressureFrame(ctrlBytes);
                if (bp.StopSendPeriodMs > 0)
                {
                    await Task.Delay((int)Math.Min(bp.StopSendPeriodMs, 500), cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }
}
