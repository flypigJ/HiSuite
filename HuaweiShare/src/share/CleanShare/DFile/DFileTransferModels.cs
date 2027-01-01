using CleanShare.Common;

namespace CleanShare.DFile;

/// <summary>
/// Describes a file to transmit over a DFile TCP or UDP session.
/// </summary>
public sealed class DFileSendItem
{
    public string RelativeFileName { get; }
    public string SourceFilePath { get; }
    public long FileSize { get; }

    public DFileSendItem(string relativeFileName, string sourceFilePath)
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

/// <summary>
/// Metadata of a verified file written to disk by a DFile receiver.
/// </summary>
public sealed record DFileReceivedFile(
    ushort FileId,
    string RelativeFileName,
    string DestinationFullPath,
    long FileSize);

/// <summary>
/// Diagnostic summary returned upon DFile session completion.
/// </summary>
public sealed record DFileTransferSummary(
    DFileConnectionType ConnectionType,
    uint NegotiatedChunkSize,
    IReadOnlyList<DFileReceivedFile> ReceivedFiles,
    int SelectiveAckFramesSentOrReceived,
    int RetransmittedBlocks);
