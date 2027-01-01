using System.Buffers.Binary;
using System.Text;
using CleanShare.Common;

namespace CleanShare.DFile;

/// <summary>
/// FrameType values (0x01..0x0E) in byte 0 of the 8-byte Big-Endian DFile frame header.
/// </summary>
public enum DFileFrameType : byte
{
    FileHeader = 0x01,
    FileHeaderConfirm = 0x02,
    FileTransferReq = 0x03,
    FileData = 0x04,
    FileDataAck = 0x05,
    FileTransferDone = 0x06,
    FileTransferDoneAck = 0x07,
    Setting = 0x08,
    Rst = 0x09,
    FlowControl = 0x0A,
    CongestionControl = 0x0B,
    PeerDown = 0x0C,
    BackPressure = 0x0D,
    FileIdSucc = 0x0E,
}

/// <summary>
/// Chunk boundary flags carried in byte 1 of <see cref="DFileFrameType.FileData"/> frames.
/// </summary>
public static class DFileDataFlags
{
    public const byte MiddleChunk = 0x00;
    public const byte FirstChunk = 0x01;
    public const byte LastOrSingleChunk = 0x03;

    public static byte ForBlock(uint blockIndex, uint totalBlocks)
    {
        if (totalBlocks <= 1 || blockIndex + 1 == totalBlocks)
        {
            return LastOrSingleChunk;
        }

        return blockIndex == 0 ? FirstChunk : MiddleChunk;
    }
}

/// <summary>
/// Transport bearer identifier negotiated inside <see cref="DFileFrameType.Setting"/>.
/// </summary>
public enum DFileConnectionType : ushort
{
    WlanUdp = 1,
    Tcp = 2,
}

/// <summary>
/// Unified 8-byte Big-Endian DFile frame header:
/// <c>[u8 FrameType][u8 Flags][BE16 SessionId][BE16 TransId][BE16 PayloadLength]</c>.
/// </summary>
public readonly record struct DFileFrameHeader(
    DFileFrameType FrameType,
    byte Flags,
    ushort SessionId,
    ushort TransId,
    ushort PayloadLength)
{
    public const int Size = 8;

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < Size)
        {
            throw new ArgumentException("Destination buffer must be at least 8 bytes.", nameof(destination));
        }

        destination[0] = (byte)FrameType;
        destination[1] = Flags;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), SessionId);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4, 2), TransId);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(6, 2), PayloadLength);
    }

    public static DFileFrameHeader ReadFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length < Size)
        {
            throw new InvalidDataException($"DFile frame header requires 8 bytes, got {source.Length}.");
        }

        byte rawType = source[0];
        if (rawType is < 0x01 or > 0x0E)
        {
            throw new InvalidDataException($"Unsupported DFile FrameType 0x{rawType:X2}.");
        }

        byte flags = source[1];
        ushort sessionId = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(2, 2));
        ushort transId = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(4, 2));
        ushort payloadLen = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(6, 2));

        DFileFrameType type = (DFileFrameType)rawType;
        if (type == DFileFrameType.Setting && (sessionId != 0 || transId != 0))
        {
            throw new InvalidDataException(
                $"SETTING_FRAME (0x08) must have SessionId == 0 and TransId == 0, got SessionId={sessionId}, TransId={transId}.");
        }

        return new DFileFrameHeader(type, flags, sessionId, transId, payloadLen);
    }
}

public sealed record DFileSettingPayload(
    DFileConnectionType ConnType,
    ushort Mtu,
    uint DFileVersion = 2,
    uint AbmCapability = 0,
    uint Capability = 0,
    uint DataFrameSize = 1360,
    uint CapsCheck = 0);

public sealed record DFileHeaderEntry(ushort FileId, long FileSize, string FileName);

public sealed record DFileMissingBlock(ushort FileId, uint MissingBlockIndex);

public sealed record DFileDataAckPayload(
    ushort RecvFrameRate,
    uint CurRetryCount,
    IReadOnlyList<DFileMissingBlock> MissingBlocks);

public sealed record DFileBackPressurePayload(
    byte RecvListOverIo,
    byte RecvBufThreshold,
    uint StopSendPeriodMs);

public sealed record DFileDataFramePayload(
    byte Flags,
    ushort SessionId,
    ushort TransId,
    ushort FileId,
    uint BlockIndex,
    ReadOnlyMemory<byte> Data);

/// <summary>
/// Strict Big-Endian encoder and decoder for all DFile frame types (0x01..0x0E).
/// </summary>
public static class DFileFrameCodec
{
    public const int StandardSettingPayloadSize = 24;
    public const int LegacySettingPayloadSize = 4;
    public const int MinMtu = 512;
    public const int MaxMtu = 65500;
    public const int MaxDataChunkBytes = ushort.MaxValue - 6;

    public static byte[] EncodeSettingFrame(DFileSettingPayload setting, ushort sessionId = 0, ushort transId = 0)
    {
        ArgumentNullException.ThrowIfNull(setting);
        if (sessionId != 0 || transId != 0)
        {
            throw new ArgumentException("SETTING_FRAME requires SessionId == 0 and TransId == 0.");
        }

        if (setting.ConnType is not (DFileConnectionType.WlanUdp or DFileConnectionType.Tcp))
        {
            throw new ArgumentOutOfRangeException(nameof(setting), "Invalid DFile connection type.");
        }

        if (setting.Mtu is < MinMtu or > MaxMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(setting), $"MTU must be in [{MinMtu}, {MaxMtu}].");
        }

        if (setting.DataFrameSize is 0 or > MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(setting), $"DataFrameSize must be in [1, {MaxDataChunkBytes}].");
        }

        byte[] frame = new byte[DFileFrameHeader.Size + StandardSettingPayloadSize];
        new DFileFrameHeader(DFileFrameType.Setting, 0, 0, 0, StandardSettingPayloadSize).WriteTo(frame);

        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        BinaryPrimitives.WriteUInt16BigEndian(p.Slice(0, 2), (ushort)setting.ConnType);
        BinaryPrimitives.WriteUInt16BigEndian(p.Slice(2, 2), setting.Mtu);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(4, 4), setting.DFileVersion);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(8, 4), setting.AbmCapability);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(12, 4), setting.Capability);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(16, 4), setting.DataFrameSize);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(20, 4), setting.CapsCheck);
        return frame;
    }

    public static DFileSettingPayload DecodeSettingFrame(ReadOnlySpan<byte> fullFrame)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, DFileFrameType.Setting, out DFileFrameHeader header);
        if (header.SessionId != 0 || header.TransId != 0)
        {
            throw new InvalidDataException("SETTING_FRAME must have SessionId == 0 and TransId == 0.");
        }

        if (p.Length == LegacySettingPayloadSize)
        {
            uint legacyVersion = BinaryPrimitives.ReadUInt32BigEndian(p);
            return new DFileSettingPayload(DFileConnectionType.Tcp, 1400, legacyVersion, 0, 0, 1360, 0);
        }

        if (p.Length != StandardSettingPayloadSize)
        {
            throw new InvalidDataException($"SETTING_FRAME payload must be 24 (or legacy 4) bytes, got {p.Length}.");
        }

        ushort rawConnType = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(0, 2));
        if (rawConnType is not (1 or 2))
        {
            throw new InvalidDataException($"Invalid SETTING_FRAME connType {rawConnType}.");
        }

        ushort mtu = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(2, 2));
        if (mtu is < MinMtu or > MaxMtu)
        {
            throw new InvalidDataException($"SETTING_FRAME MTU {mtu} is outside [{MinMtu}, {MaxMtu}].");
        }

        uint ver = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(4, 4));
        uint abm = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(8, 4));
        uint cap = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(12, 4));
        uint dataFrameSize = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(16, 4));
        if (dataFrameSize is 0 or > MaxDataChunkBytes)
        {
            throw new InvalidDataException($"SETTING_FRAME dataFrameSize {dataFrameSize} is out of range.");
        }

        uint capsCheck = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(20, 4));
        return new DFileSettingPayload((DFileConnectionType)rawConnType, mtu, ver, abm, cap, dataFrameSize, capsCheck);
    }

    public static byte[] EncodeFileHeaderFrame(ushort sessionId, ushort transId, IReadOnlyList<DFileHeaderEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count is 0 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(entries), "FILE_HEADER_FRAME requires at least 1 entry.");
        }

        int payloadLen = 2;
        byte[][] encodedNames = new byte[entries.Count][];
        for (int i = 0; i < entries.Count; i++)
        {
            DFileHeaderEntry entry = entries[i];
            if (entry.FileId == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(entries), "fileId must start at >= 1.");
            }

            if (entry.FileSize < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(entries), "fileSize must be non-negative.");
            }

            string normalizedName = PathSafetyValidator.ValidateSafeRelativePath(entry.FileName);
            byte[] nameBytes = Encoding.UTF8.GetBytes(normalizedName);
            if (nameBytes.Length is 0 or > ushort.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(entries), "UTF-8 file name length must be in 1..65535.");
            }

            encodedNames[i] = nameBytes;
            payloadLen += 12 + nameBytes.Length;
        }

        if (payloadLen > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(entries), "Encoded FILE_HEADER_FRAME payload exceeds 65535 bytes.");
        }

        byte[] frame = new byte[DFileFrameHeader.Size + payloadLen];
        new DFileFrameHeader(DFileFrameType.FileHeader, DFileDataFlags.LastOrSingleChunk, sessionId, transId, (ushort)payloadLen)
            .WriteTo(frame);

        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        BinaryPrimitives.WriteUInt16BigEndian(p.Slice(0, 2), (ushort)entries.Count);
        int offset = 2;
        for (int i = 0; i < entries.Count; i++)
        {
            DFileHeaderEntry entry = entries[i];
            byte[] nameBytes = encodedNames[i];
            BinaryPrimitives.WriteUInt16BigEndian(p.Slice(offset, 2), entry.FileId);
            BinaryPrimitives.WriteInt64BigEndian(p.Slice(offset + 2, 8), entry.FileSize);
            BinaryPrimitives.WriteUInt16BigEndian(p.Slice(offset + 10, 2), (ushort)nameBytes.Length);
            nameBytes.CopyTo(p.Slice(offset + 12, nameBytes.Length));
            offset += 12 + nameBytes.Length;
        }

        return frame;
    }

    public static (DFileFrameHeader Header, IReadOnlyList<DFileHeaderEntry> Entries) DecodeFileHeaderFrame(ReadOnlySpan<byte> fullFrame)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, DFileFrameType.FileHeader, out DFileFrameHeader header);
        if (p.Length < 2)
        {
            throw new InvalidDataException("FILE_HEADER_FRAME payload is shorter than 2 bytes.");
        }

        ushort nodeCount = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(0, 2));
        if (nodeCount == 0)
        {
            throw new InvalidDataException("FILE_HEADER_FRAME nodeCount must be > 0.");
        }

        List<DFileHeaderEntry> entries = new(nodeCount);
        int offset = 2;
        for (int i = 0; i < nodeCount; i++)
        {
            if (p.Length - offset < 12)
            {
                throw new InvalidDataException("Truncated FILE_HEADER_FRAME metadata entry.");
            }

            ushort fileId = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(offset, 2));
            if (fileId == 0)
            {
                throw new InvalidDataException("FILE_HEADER_FRAME fileId must be >= 1.");
            }

            long fileSize = BinaryPrimitives.ReadInt64BigEndian(p.Slice(offset + 2, 8));
            if (fileSize < 0)
            {
                throw new InvalidDataException($"FILE_HEADER_FRAME fileId {fileId} has negative size {fileSize}.");
            }

            ushort nameByteLen = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(offset + 10, 2));
            if (nameByteLen == 0 || p.Length - (offset + 12) < nameByteLen)
            {
                throw new InvalidDataException($"Invalid or truncated file name on fileId {fileId}.");
            }

            string rawName = Encoding.UTF8.GetString(p.Slice(offset + 12, nameByteLen));
            string validatedName = PathSafetyValidator.ValidateSafeRelativePath(rawName);

            entries.Add(new DFileHeaderEntry(fileId, fileSize, validatedName));
            offset += 12 + nameByteLen;
        }

        if (offset != p.Length)
        {
            throw new InvalidDataException("FILE_HEADER_FRAME contains trailing unparsed bytes.");
        }

        return (header, entries);
    }

    public static byte[] EncodeFileIdListFrame(
        DFileFrameType frameType,
        ushort sessionId,
        ushort transId,
        IReadOnlyList<ushort> fileIds)
    {
        if (frameType is not (
            DFileFrameType.FileHeaderConfirm or
            DFileFrameType.FileTransferReq or
            DFileFrameType.FileTransferDone or
            DFileFrameType.FileTransferDoneAck or
            DFileFrameType.FileIdSucc))
        {
            throw new ArgumentOutOfRangeException(nameof(frameType), $"FrameType {frameType} is not a fileId list frame.");
        }

        ArgumentNullException.ThrowIfNull(fileIds);
        if (fileIds.Count == 0 || fileIds.Count * 2 > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(fileIds), "fileId list must be non-empty and fit in BE16 payload.");
        }

        ushort payloadLen = (ushort)(fileIds.Count * 2);
        byte[] frame = new byte[DFileFrameHeader.Size + payloadLen];
        new DFileFrameHeader(frameType, DFileDataFlags.LastOrSingleChunk, sessionId, transId, payloadLen).WriteTo(frame);

        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        for (int i = 0; i < fileIds.Count; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(p.Slice(i * 2, 2), fileIds[i]);
        }

        return frame;
    }

    public static IReadOnlyList<ushort> DecodeFileIdListFrame(ReadOnlySpan<byte> fullFrame, DFileFrameType expectedType)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, expectedType, out _);
        if (p.Length == 0 || (p.Length & 1) != 0)
        {
            throw new InvalidDataException($"{expectedType} PayloadLength must be a non-zero even byte count, got {p.Length}.");
        }

        int count = p.Length / 2;
        ushort[] ids = new ushort[count];
        for (int i = 0; i < count; i++)
        {
            ids[i] = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(i * 2, 2));
        }

        return ids;
    }

    public static byte[] EncodeFileDataFrame(
        byte flags,
        ushort sessionId,
        ushort transId,
        ushort fileId,
        uint blockIndex,
        ReadOnlySpan<byte> chunkBytes)
    {
        if (flags is not (DFileDataFlags.FirstChunk or DFileDataFlags.MiddleChunk or DFileDataFlags.LastOrSingleChunk))
        {
            throw new ArgumentOutOfRangeException(nameof(flags), $"Invalid FILE_DATA_FRAME flags 0x{flags:X2}.");
        }

        if (fileId == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(fileId), "fileId must be >= 1.");
        }

        if (chunkBytes.Length > MaxDataChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkBytes), $"Chunk exceeds {MaxDataChunkBytes} bytes.");
        }

        ushort payloadLen = (ushort)(6 + chunkBytes.Length);
        byte[] frame = new byte[DFileFrameHeader.Size + payloadLen];
        new DFileFrameHeader(DFileFrameType.FileData, flags, sessionId, transId, payloadLen).WriteTo(frame);

        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        BinaryPrimitives.WriteUInt16BigEndian(p.Slice(0, 2), fileId);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(2, 4), blockIndex);
        chunkBytes.CopyTo(p.Slice(6));
        return frame;
    }

    public static DFileDataFramePayload DecodeFileDataFrame(ReadOnlyMemory<byte> fullFrame)
    {
        ReadOnlySpan<byte> span = fullFrame.Span;
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(span, DFileFrameType.FileData, out DFileFrameHeader header);
        if (header.Flags is not (DFileDataFlags.FirstChunk or DFileDataFlags.MiddleChunk or DFileDataFlags.LastOrSingleChunk))
        {
            throw new InvalidDataException($"Invalid FILE_DATA_FRAME flags 0x{header.Flags:X2}.");
        }

        if (p.Length < 6)
        {
            throw new InvalidDataException("FILE_DATA_FRAME payload must be at least 6 bytes.");
        }

        ushort fileId = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(0, 2));
        if (fileId == 0)
        {
            throw new InvalidDataException("FILE_DATA_FRAME fileId must be >= 1.");
        }

        uint blockIndex = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(2, 4));
        ReadOnlyMemory<byte> dataSlice = fullFrame.Slice(DFileFrameHeader.Size + 6, p.Length - 6);
        return new DFileDataFramePayload(header.Flags, header.SessionId, header.TransId, fileId, blockIndex, dataSlice);
    }

    public static byte[] EncodeFileDataAckFrame(ushort sessionId, ushort transId, DFileDataAckPayload ack)
    {
        ArgumentNullException.ThrowIfNull(ack);
        int payloadLen = 12 + ack.MissingBlocks.Count * 6;
        if (payloadLen > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(ack), "FILE_DATA_ACK_FRAME missing block list exceeds 65535 bytes.");
        }

        byte[] frame = new byte[DFileFrameHeader.Size + payloadLen];
        new DFileFrameHeader(DFileFrameType.FileDataAck, 0, sessionId, transId, (ushort)payloadLen).WriteTo(frame);

        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        BinaryPrimitives.WriteUInt16BigEndian(p.Slice(0, 2), ack.RecvFrameRate);
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(2, 4), ack.CurRetryCount);
        p.Slice(6, 6).Clear();

        int offset = 12;
        foreach (DFileMissingBlock missing in ack.MissingBlocks)
        {
            BinaryPrimitives.WriteUInt16BigEndian(p.Slice(offset, 2), missing.FileId);
            BinaryPrimitives.WriteUInt32BigEndian(p.Slice(offset + 2, 4), missing.MissingBlockIndex);
            offset += 6;
        }

        return frame;
    }

    public static DFileDataAckPayload DecodeFileDataAckFrame(ReadOnlySpan<byte> fullFrame)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, DFileFrameType.FileDataAck, out _);
        if (p.Length < 12 || (p.Length - 12) % 6 != 0)
        {
            throw new InvalidDataException($"Invalid FILE_DATA_ACK_FRAME payload length {p.Length}.");
        }

        ushort rate = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(0, 2));
        uint retryCount = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(2, 4));
        int recordCount = (p.Length - 12) / 6;
        List<DFileMissingBlock> missing = new(recordCount);
        int offset = 12;
        for (int i = 0; i < recordCount; i++)
        {
            ushort fileId = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(offset, 2));
            uint blockIndex = BinaryPrimitives.ReadUInt32BigEndian(p.Slice(offset + 2, 4));
            missing.Add(new DFileMissingBlock(fileId, blockIndex));
            offset += 6;
        }

        return new DFileDataAckPayload(rate, retryCount, missing);
    }

    public static byte[] EncodeBackPressureFrame(ushort sessionId, ushort transId, DFileBackPressurePayload bp)
    {
        ArgumentNullException.ThrowIfNull(bp);
        byte[] frame = new byte[DFileFrameHeader.Size + 6];
        new DFileFrameHeader(DFileFrameType.BackPressure, 0, sessionId, transId, 6).WriteTo(frame);
        Span<byte> p = frame.AsSpan(DFileFrameHeader.Size);
        p[0] = bp.RecvListOverIo;
        p[1] = bp.RecvBufThreshold;
        BinaryPrimitives.WriteUInt32BigEndian(p.Slice(2, 4), bp.StopSendPeriodMs);
        return frame;
    }

    public static DFileBackPressurePayload DecodeBackPressureFrame(ReadOnlySpan<byte> fullFrame)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, DFileFrameType.BackPressure, out _);
        if (p.Length != 6)
        {
            throw new InvalidDataException($"BACK_PRESSURE_FRAME payload must be 6 bytes, got {p.Length}.");
        }

        return new DFileBackPressurePayload(
            p[0],
            p[1],
            BinaryPrimitives.ReadUInt32BigEndian(p.Slice(2, 4)));
    }

    public static byte[] EncodeControlSignalFrame(
        DFileFrameType frameType,
        ushort sessionId,
        ushort transId,
        uint codeOrWindow = 0)
    {
        if (frameType is not (
            DFileFrameType.Rst or
            DFileFrameType.FlowControl or
            DFileFrameType.CongestionControl or
            DFileFrameType.PeerDown))
        {
            throw new ArgumentOutOfRangeException(nameof(frameType));
        }

        byte[] frame = new byte[DFileFrameHeader.Size + 4];
        new DFileFrameHeader(frameType, 0, sessionId, transId, 4).WriteTo(frame);
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(DFileFrameHeader.Size, 4), codeOrWindow);
        return frame;
    }

    public static (DFileFrameHeader Header, uint CodeOrWindow) DecodeControlSignalFrame(
        ReadOnlySpan<byte> fullFrame,
        DFileFrameType expectedType)
    {
        ReadOnlySpan<byte> p = ExtractVerifiedPayload(fullFrame, expectedType, out DFileFrameHeader header);
        uint value = p.Length >= 4 ? BinaryPrimitives.ReadUInt32BigEndian(p[..4]) : 0;
        return (header, value);
    }

    private static ReadOnlySpan<byte> ExtractVerifiedPayload(
        ReadOnlySpan<byte> fullFrame,
        DFileFrameType expectedType,
        out DFileFrameHeader header)
    {
        header = DFileFrameHeader.ReadFrom(fullFrame);
        if (header.FrameType != expectedType)
        {
            throw new InvalidDataException($"Expected DFile FrameType {expectedType}, got {header.FrameType}.");
        }

        if (fullFrame.Length != DFileFrameHeader.Size + header.PayloadLength)
        {
            throw new InvalidDataException(
                $"DFile frame length mismatch: header declared {DFileFrameHeader.Size + header.PayloadLength}, got {fullFrame.Length}.");
        }

        return fullFrame.Slice(DFileFrameHeader.Size, header.PayloadLength);
    }
}
