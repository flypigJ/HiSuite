using System.Net;
using System.Net.Sockets;
using Microsoft.Win32.SafeHandles;
using CleanShare.Common;

namespace CleanShare.DFile;

/// <summary>
/// Loopback DFile receiver over UDP datagram transport (127.0.0.1) with missing-block detection
/// and selective retransmission via <see cref="DFileFrameType.FileDataAck"/>.
/// </summary>
public sealed class DFileUdpServer : IDisposable
{
    private const int MaxMissingBlocksPerAck = 180;
    private readonly UdpClient _udp;
    private readonly string _destinationRoot;

    public int Port { get; }
    public ushort Mtu { get; }
    public uint MaxDataFrameSize { get; }

    public DFileUdpServer(string destinationRoot, ushort mtu = 1400, uint maxDataFrameSize = 1360)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        if (mtu is < DFileFrameCodec.MinMtu or > DFileFrameCodec.MaxMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(mtu));
        }

        if (maxDataFrameSize is 0 or > DFileFrameCodec.MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDataFrameSize));
        }

        _destinationRoot = Path.GetFullPath(destinationRoot);
        Directory.CreateDirectory(_destinationRoot);
        Mtu = mtu;
        MaxDataFrameSize = maxDataFrameSize;

        _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        _udp.Client.ReceiveBufferSize = 1024 * 1024;
        _udp.Client.SendBufferSize = 1024 * 1024;
        Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
    }

    public async Task<DFileTransferSummary> ReceiveSessionAsync(CancellationToken cancellationToken = default)
    {
        uint negotiatedChunkSize = MaxDataFrameSize;
        Dictionary<ushort, UdpFileState>? fileStates = null;
        byte[]? cachedSettingReply = null;
        byte[]? cachedHeaderConfirmReply = null;
        ushort sessionId = 0;
        ushort transId = 0;
        uint retryCount = 0;
        int selectiveAckFramesSent = 0;
        int retransmittedBlocksObserved = 0;
        bool missingWasReported = false;

        try
        {
            while (true)
            {
                UdpReceiveResult datagram = await _udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (!IPAddress.IsLoopback(datagram.RemoteEndPoint.Address))
                {
                    continue;
                }

                byte[] buf = datagram.Buffer;
                DFileFrameHeader header = DFileFrameHeader.ReadFrom(buf);

                switch (header.FrameType)
                {
                    case DFileFrameType.Setting:
                    {
                        DFileSettingPayload peerSetting = DFileFrameCodec.DecodeSettingFrame(buf);
                        negotiatedChunkSize = Math.Min(peerSetting.DataFrameSize, MaxDataFrameSize);
                        ushort negotiatedMtu = Math.Min(peerSetting.Mtu, Mtu);

                        cachedSettingReply = DFileFrameCodec.EncodeSettingFrame(new DFileSettingPayload(
                            DFileConnectionType.WlanUdp,
                            Mtu: negotiatedMtu,
                            DFileVersion: 2,
                            DataFrameSize: negotiatedChunkSize));

                        await _udp.SendAsync(cachedSettingReply, datagram.RemoteEndPoint, cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    case DFileFrameType.FileHeader:
                    {
                        if (fileStates is null)
                        {
                            (DFileFrameHeader hdr, IReadOnlyList<DFileHeaderEntry> entries) =
                                DFileFrameCodec.DecodeFileHeaderFrame(buf);
                            sessionId = hdr.SessionId;
                            transId = hdr.TransId;

                            fileStates = new Dictionary<ushort, UdpFileState>(entries.Count);
                            List<ushort> confirmedIds = new(entries.Count);

                            foreach (DFileHeaderEntry entry in entries)
                            {
                                string destPath = PathSafetyValidator.ResolveSafeDestinationPath(_destinationRoot, entry.FileName);
                                string? dir = Path.GetDirectoryName(destPath);
                                if (!string.IsNullOrEmpty(dir))
                                {
                                    Directory.CreateDirectory(dir);
                                }

                                SafeFileHandle handle = File.OpenHandle(
                                    destPath,
                                    FileMode.Create,
                                    FileAccess.Write,
                                    FileShare.None,
                                    FileOptions.Asynchronous);

                                uint expectedBlocks = entry.FileSize == 0
                                    ? 1u
                                    : (uint)((entry.FileSize + negotiatedChunkSize - 1) / negotiatedChunkSize);

                                fileStates.Add(entry.FileId, new UdpFileState(entry, destPath, handle, expectedBlocks));
                                confirmedIds.Add(entry.FileId);
                            }

                            cachedHeaderConfirmReply = DFileFrameCodec.EncodeFileIdListFrame(
                                DFileFrameType.FileHeaderConfirm,
                                sessionId,
                                transId,
                                confirmedIds);
                        }

                        if (cachedHeaderConfirmReply is not null)
                        {
                            await _udp.SendAsync(cachedHeaderConfirmReply, datagram.RemoteEndPoint, cancellationToken)
                                .ConfigureAwait(false);
                        }
                        break;
                    }

                    case DFileFrameType.FileData:
                    {
                        if (fileStates is null)
                        {
                            break;
                        }

                        DFileDataFramePayload dataPayload = DFileFrameCodec.DecodeFileDataFrame(buf);
                        if (!fileStates.TryGetValue(dataPayload.FileId, out UdpFileState? state))
                        {
                            throw new InvalidDataException($"Unknown UDP fileId {dataPayload.FileId}.");
                        }

                        if (dataPayload.BlockIndex >= state.ExpectedBlocks)
                        {
                            throw new InvalidDataException(
                                $"UDP blockIndex {dataPayload.BlockIndex} out of bounds for fileId {dataPayload.FileId}.");
                        }

                        if (!state.ReceivedBlocks[dataPayload.BlockIndex])
                        {
                            long fileOffset = (long)dataPayload.BlockIndex * negotiatedChunkSize;
                            if (fileOffset + dataPayload.Data.Length > state.Entry.FileSize)
                            {
                                throw new InvalidDataException(
                                    $"UDP FILE_DATA_FRAME exceeds declared size for fileId {dataPayload.FileId}.");
                            }

                            if (dataPayload.Data.Length > 0)
                            {
                                await RandomAccess.WriteAsync(state.Handle, dataPayload.Data, fileOffset, cancellationToken)
                                    .ConfigureAwait(false);
                            }

                            state.ReceivedBlocks[dataPayload.BlockIndex] = true;
                            state.ReceivedBlockCount++;
                            state.ReceivedBytes += dataPayload.Data.Length;
                            if (missingWasReported)
                            {
                                retransmittedBlocksObserved++;
                            }
                        }
                        break;
                    }

                    case DFileFrameType.FileTransferDone:
                    {
                        if (fileStates is null)
                        {
                            break;
                        }

                        IReadOnlyList<ushort> requestedDoneIds =
                            DFileFrameCodec.DecodeFileIdListFrame(buf, DFileFrameType.FileTransferDone);

                        List<DFileMissingBlock> missing = CollectMissingBlocks(fileStates, MaxMissingBlocksPerAck);
                        if (missing.Count > 0)
                        {
                            missingWasReported = true;
                            retryCount++;
                            selectiveAckFramesSent++;

                            byte[] nackFrame = DFileFrameCodec.EncodeFileDataAckFrame(
                                sessionId,
                                transId,
                                new DFileDataAckPayload(RecvFrameRate: 1000, CurRetryCount: retryCount, MissingBlocks: missing));

                            await _udp.SendAsync(nackFrame, datagram.RemoteEndPoint, cancellationToken).ConfigureAwait(false);
                            break;
                        }

                        List<DFileReceivedFile> completed = new(fileStates.Count);
                        foreach (ushort id in requestedDoneIds)
                        {
                            if (!fileStates.TryGetValue(id, out UdpFileState? state))
                            {
                                throw new InvalidDataException($"FILE_TRANSFER_DONE_FRAME contained unknown fileId {id}.");
                            }

                            if (state.ReceivedBytes != state.Entry.FileSize)
                            {
                                throw new InvalidDataException(
                                    $"Received byte count {state.ReceivedBytes} != expected {state.Entry.FileSize} on fileId {id}.");
                            }

                            RandomAccess.FlushToDisk(state.Handle);
                            state.Dispose();
                            completed.Add(new DFileReceivedFile(id, state.Entry.FileName, state.FullPath, state.Entry.FileSize));
                        }

                        byte[] doneAck = DFileFrameCodec.EncodeFileIdListFrame(
                            DFileFrameType.FileTransferDoneAck,
                            sessionId,
                            transId,
                            requestedDoneIds);

                        await _udp.SendAsync(doneAck, datagram.RemoteEndPoint, cancellationToken).ConfigureAwait(false);
                        return new DFileTransferSummary(
                            DFileConnectionType.WlanUdp,
                            negotiatedChunkSize,
                            completed,
                            selectiveAckFramesSent,
                            retransmittedBlocksObserved);
                    }
                }
            }
        }
        finally
        {
            if (fileStates is not null)
            {
                foreach (UdpFileState state in fileStates.Values)
                {
                    state.Dispose();
                }
            }
        }
    }

    private static List<DFileMissingBlock> CollectMissingBlocks(Dictionary<ushort, UdpFileState> states, int maxCount)
    {
        List<DFileMissingBlock> missing = [];
        foreach ((ushort fileId, UdpFileState state) in states)
        {
            if (state.ReceivedBlockCount == state.ExpectedBlocks)
            {
                continue;
            }

            for (uint b = 0; b < state.ExpectedBlocks; b++)
            {
                if (!state.ReceivedBlocks[b])
                {
                    missing.Add(new DFileMissingBlock(fileId, b));
                    if (missing.Count >= maxCount)
                    {
                        return missing;
                    }
                }
            }
        }

        return missing;
    }

    public void Dispose()
    {
        _udp.Dispose();
    }

    private sealed class UdpFileState(
        DFileHeaderEntry entry,
        string fullPath,
        SafeFileHandle handle,
        uint expectedBlocks) : IDisposable
    {
        public DFileHeaderEntry Entry { get; } = entry;
        public string FullPath { get; } = fullPath;
        public SafeFileHandle Handle { get; } = handle;
        public uint ExpectedBlocks { get; } = expectedBlocks;
        public bool[] ReceivedBlocks { get; } = new bool[expectedBlocks];
        public uint ReceivedBlockCount { get; set; }
        public long ReceivedBytes { get; set; }

        public void Dispose()
        {
            if (!Handle.IsClosed)
            {
                Handle.Dispose();
            }
        }
    }
}

/// <summary>
/// Loopback DFile sender over UDP datagram transport (127.0.0.1) supporting
/// <see cref="DFileFrameType.FileDataAck"/> selective missing-block retransmission.
/// </summary>
public sealed class DFileUdpClient
{
    public ushort SessionId { get; }
    public ushort Mtu { get; }
    public uint PreferredDataFrameSize { get; }

    /// <summary>
    /// Optional deterministic packet-loss injection hook for testing:
    /// parameters are <c>(fileId, blockIndex, sendAttemptNumber)</c>; return <see langword="true"/> to drop the datagram.
    /// </summary>
    public Func<ushort, uint, int, bool>? OutboundDataDropPredicate { get; set; }

    public DFileUdpClient(ushort sessionId = 1, ushort mtu = 1400, uint preferredDataFrameSize = 1360)
    {
        if (sessionId == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sessionId), "File session ID must be >= 1.");
        }

        if (mtu is < DFileFrameCodec.MinMtu or > DFileFrameCodec.MaxMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(mtu));
        }

        if (preferredDataFrameSize is 0 or > DFileFrameCodec.MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(preferredDataFrameSize));
        }

        SessionId = sessionId;
        Mtu = mtu;
        PreferredDataFrameSize = preferredDataFrameSize;
    }

    public async Task<(uint NegotiatedChunkSize, int SelectiveAckRounds, int RetransmittedBlocks)> SendFilesAsync(
        int serverPort,
        IReadOnlyList<DFileSendItem> files,
        Action<int>? onProgressPercent = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (files.Count == 0)
        {
            throw new ArgumentException("At least one file is required.", nameof(files));
        }

        using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        udp.Client.ReceiveBufferSize = 1024 * 1024;
        udp.Client.SendBufferSize = 1024 * 1024;
        IPEndPoint remote = new(IPAddress.Loopback, serverPort);

        // 1. SETTING_FRAME negotiation with retry
        byte[] settingReq = DFileFrameCodec.EncodeSettingFrame(new DFileSettingPayload(
            DFileConnectionType.WlanUdp,
            Mtu: Mtu,
            DFileVersion: 2,
            DataFrameSize: PreferredDataFrameSize));

        byte[] settingRespBytes = await SendAndReceiveWithRetryAsync(
            udp,
            remote,
            settingReq,
            expectedType: DFileFrameType.Setting,
            cancellationToken).ConfigureAwait(false);

        DFileSettingPayload remoteSetting = DFileFrameCodec.DecodeSettingFrame(settingRespBytes);
        uint chunkSize = Math.Min(PreferredDataFrameSize, remoteSetting.DataFrameSize);

        // 2. FILE_HEADER_FRAME -> FILE_HEADER_CONFIRM_FRAME
        const ushort transId = 1;
        List<DFileHeaderEntry> headerEntries = new(files.Count);
        List<ushort> allFileIds = new(files.Count);
        Dictionary<ushort, DFileSendItem> fileMap = new(files.Count);
        Dictionary<(ushort FileId, uint BlockIndex), int> blockAttemptCounts = [];
        long totalBytes = 0;

        for (int i = 0; i < files.Count; i++)
        {
            ushort fileId = checked((ushort)(i + 1));
            headerEntries.Add(new DFileHeaderEntry(fileId, files[i].FileSize, files[i].RelativeFileName));
            allFileIds.Add(fileId);
            fileMap.Add(fileId, files[i]);
            totalBytes = checked(totalBytes + files[i].FileSize);
        }

        byte[] headerFrame = DFileFrameCodec.EncodeFileHeaderFrame(SessionId, transId, headerEntries);
        byte[] confirmResp = await SendAndReceiveWithRetryAsync(
            udp,
            remote,
            headerFrame,
            expectedType: DFileFrameType.FileHeaderConfirm,
            cancellationToken).ConfigureAwait(false);

        IReadOnlyList<ushort> confirmedIds = DFileFrameCodec.DecodeFileIdListFrame(confirmResp, DFileFrameType.FileHeaderConfirm);
        if (confirmedIds.Count != files.Count)
        {
            throw new InvalidDataException($"UDP server confirmed {confirmedIds.Count}/{files.Count} files.");
        }

        // 3. Open SafeFileHandles for random-access initial send & selective retransmission
        Dictionary<ushort, SafeFileHandle> handles = new(files.Count);
        try
        {
            foreach ((ushort fileId, DFileSendItem item) in fileMap)
            {
                handles.Add(fileId, File.OpenHandle(item.SourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.Asynchronous));
            }

            byte[] chunkBuffer = new byte[chunkSize];
            long sentBytes = 0;
            int datagramsSinceYield = 0;

            foreach (ushort fileId in allFileIds)
            {
                DFileSendItem item = fileMap[fileId];
                uint totalBlocks = item.FileSize == 0 ? 1u : (uint)((item.FileSize + chunkSize - 1) / chunkSize);

                for (uint blockIndex = 0; blockIndex < totalBlocks; blockIndex++)
                {
                    int sentLen = await SendSingleBlockAsync(
                        udp,
                        remote,
                        handles[fileId],
                        item.FileSize,
                        chunkSize,
                        transId,
                        fileId,
                        blockIndex,
                        totalBlocks,
                        chunkBuffer,
                        blockAttemptCounts,
                        cancellationToken).ConfigureAwait(false);

                    sentBytes += sentLen;
                    if (++datagramsSinceYield >= 128)
                    {
                        datagramsSinceYield = 0;
                        await Task.Delay(1, cancellationToken).ConfigureAwait(false);
                    }
                }

                if (totalBytes > 0 && onProgressPercent is not null)
                {
                    onProgressPercent((int)(sentBytes * 100 / totalBytes));
                }
            }

            if (totalBytes == 0)
            {
                onProgressPercent?.Invoke(100);
            }

            // 4. Send FILE_TRANSFER_DONE_FRAME and service FILE_DATA_ACK_FRAME selective retransmissions
            byte[] doneFrame = DFileFrameCodec.EncodeFileIdListFrame(
                DFileFrameType.FileTransferDone,
                SessionId,
                transId,
                allFileIds);

            int ackRounds = 0;
            int retransmittedBlocks = 0;

            while (true)
            {
                await udp.SendAsync(doneFrame, remote, cancellationToken).ConfigureAwait(false);

                using CancellationTokenSource waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                waitCts.CancelAfter(TimeSpan.FromMilliseconds(120));

                UdpReceiveResult reply;
                try
                {
                    reply = await udp.ReceiveAsync(waitCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    // Timeout waiting for ACK/DONE_ACK; resend FILE_TRANSFER_DONE_FRAME.
                    continue;
                }

                DFileFrameHeader hdr = DFileFrameHeader.ReadFrom(reply.Buffer);
                if (hdr.FrameType == DFileFrameType.FileTransferDoneAck)
                {
                    IReadOnlyList<ushort> doneAckIds =
                        DFileFrameCodec.DecodeFileIdListFrame(reply.Buffer, DFileFrameType.FileTransferDoneAck);
                    if (doneAckIds.Count != allFileIds.Count)
                    {
                        throw new InvalidDataException("UDP FILE_TRANSFER_DONE_ACK_FRAME file count mismatch.");
                    }

                    return (chunkSize, ackRounds, retransmittedBlocks);
                }

                if (hdr.FrameType == DFileFrameType.FileDataAck)
                {
                    DFileDataAckPayload ack = DFileFrameCodec.DecodeFileDataAckFrame(reply.Buffer);
                    ackRounds++;

                    foreach (DFileMissingBlock missing in ack.MissingBlocks)
                    {
                        if (!fileMap.TryGetValue(missing.FileId, out DFileSendItem? item))
                        {
                            throw new InvalidDataException($"Server requested unknown missing fileId {missing.FileId}.");
                        }

                        uint totalBlocks = item.FileSize == 0 ? 1u : (uint)((item.FileSize + chunkSize - 1) / chunkSize);
                        await SendSingleBlockAsync(
                            udp,
                            remote,
                            handles[missing.FileId],
                            item.FileSize,
                            chunkSize,
                            transId,
                            missing.FileId,
                            missing.MissingBlockIndex,
                            totalBlocks,
                            chunkBuffer,
                            blockAttemptCounts,
                            cancellationToken).ConfigureAwait(false);

                        retransmittedBlocks++;
                    }
                }
            }
        }
        finally
        {
            foreach (SafeFileHandle handle in handles.Values)
            {
                handle.Dispose();
            }
        }
    }

    private async Task<int> SendSingleBlockAsync(
        UdpClient udp,
        IPEndPoint remote,
        SafeFileHandle handle,
        long fileSize,
        uint chunkSize,
        ushort transId,
        ushort fileId,
        uint blockIndex,
        uint totalBlocks,
        byte[] chunkBuffer,
        Dictionary<(ushort, uint), int> blockAttemptCounts,
        CancellationToken cancellationToken)
    {
        (ushort, uint) key = (fileId, blockIndex);
        int attempt = blockAttemptCounts.TryGetValue(key, out int prev) ? prev + 1 : 1;
        blockAttemptCounts[key] = attempt;

        int dataLen = fileSize == 0 ? 0 : (int)Math.Min(chunkSize, fileSize - (long)blockIndex * chunkSize);
        if (dataLen > 0)
        {
            long offset = (long)blockIndex * chunkSize;
            int readTotal = 0;
            while (readTotal < dataLen)
            {
                int r = await RandomAccess.ReadAsync(
                    handle,
                    chunkBuffer.AsMemory(readTotal, dataLen - readTotal),
                    offset + readTotal,
                    cancellationToken).ConfigureAwait(false);

                if (r == 0)
                {
                    throw new EndOfStreamException($"Unexpected EOF reading block {blockIndex} of fileId {fileId}.");
                }

                readTotal += r;
            }
        }

        byte flags = DFileDataFlags.ForBlock(blockIndex, totalBlocks);
        byte[] frame = DFileFrameCodec.EncodeFileDataFrame(
            flags,
            SessionId,
            transId,
            fileId,
            blockIndex,
            chunkBuffer.AsSpan(0, dataLen));

        bool drop = OutboundDataDropPredicate?.Invoke(fileId, blockIndex, attempt) ?? false;
        if (!drop)
        {
            await udp.SendAsync(frame, remote, cancellationToken).ConfigureAwait(false);
        }

        return dataLen;
    }

    private static async Task<byte[]> SendAndReceiveWithRetryAsync(
        UdpClient udp,
        IPEndPoint remote,
        byte[] requestFrame,
        DFileFrameType expectedType,
        CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await udp.SendAsync(requestFrame, remote, cancellationToken).ConfigureAwait(false);

            using CancellationTokenSource waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            waitCts.CancelAfter(TimeSpan.FromMilliseconds(120));

            try
            {
                while (true)
                {
                    UdpReceiveResult result = await udp.ReceiveAsync(waitCts.Token).ConfigureAwait(false);
                    DFileFrameHeader hdr = DFileFrameHeader.ReadFrom(result.Buffer);
                    if (hdr.FrameType == expectedType)
                    {
                        return result.Buffer;
                    }
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Retry UDP control request.
            }
        }
    }
}
