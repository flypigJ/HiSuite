namespace CleanShare.Dtcp;

/// <summary>
/// Wire string constants defined by the DTCP dual-channel control and preview protocol.
/// </summary>
public static class DtcpProtocolConstants
{
    public const int Version800Number = 800;
    public const int Version600Number = 600;

    public const string VersionPrefix = "Huawei.DTCP.Version:";
    public const string Version800 = "Huawei.DTCP.Version:800";
    public const string Version600 = "Huawei.DTCP.Version:600";

    public const string SessionPrefix = "Session:";
    public const string SpaceOk = "spaceOK";
    public const string PreviewOk = "previewOK";

    public const string Confirm = "confirm";
    public const string Reject = "reject";
    public const string RejectOk = "rejectOK";

    public const string DfileCreateSocketServerReq = "dfileCreateSocketServerReq";
    public const string DfileCreateSocketServerPortReq = "dfileCreateSocketServerPortReq";
    public const string DfileStartServerOkPrefix = "DfileStartServerOk:";
    public const string DfilePercentPrefix = "DfilePercent:";
    public const string DfileBatchFinishOk = "DfileBatchFinishOk";
    public const string DfileFinishOk = "DfileFinishOk";

    public const string Finish = "FINISH";
    public const string FinishOk = "finishOK";

    public const string Cancel = "cancel";
    public const string CancelOk = "cancelOK";
    public const string CancelAck = "cancelACK";

    public const string PreviewEndMarker = "end";

    public static string FormatVersion(int versionNumber)
    {
        if (versionNumber is not (Version800Number or Version600Number))
        {
            throw new ArgumentOutOfRangeException(
                nameof(versionNumber),
                versionNumber,
                "Supported DTCP protocol versions are 800 and 600.");
        }

        return $"{VersionPrefix}{versionNumber}";
    }

    public static int ParseVersion(string line)
    {
        if (string.IsNullOrWhiteSpace(line) || !line.StartsWith(VersionPrefix, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected DTCP version header, got '{line}'.");
        }

        ReadOnlySpan<char> numSlice = line.AsSpan(VersionPrefix.Length);
        if (!int.TryParse(numSlice, out int parsed) || parsed < Version600Number)
        {
            throw new InvalidDataException($"Invalid DTCP version value in '{line}'.");
        }

        return parsed;
    }

    public static string ParseSessionId(string line)
    {
        if (string.IsNullOrWhiteSpace(line) || !line.StartsWith(SessionPrefix, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected DTCP Session header, got '{line}'.");
        }

        string sessionId = line[SessionPrefix.Length..].Trim();
        if (string.IsNullOrEmpty(sessionId))
        {
            throw new InvalidDataException("DTCP Session identifier must not be empty.");
        }

        return sessionId;
    }
}

/// <summary>
/// Lifecycle states of a DTCP control/preview session.
/// </summary>
public enum DtcpSessionState
{
    Idle = 0,
    Handshaking = 1,
    Handshaked = 2,
    PreviewDelivered = 3,
    Authorized = 4,
    Rejected = 5,
    Transferring = 6,
    Completed = 7,
    Cancelled = 8,
    InsufficientSpace = 9,
    Failed = 10,
}

/// <summary>
/// Receiver authorization decision after inspecting incoming file preview metadata.
/// </summary>
public enum DtcpAuthorizationDecision
{
    Confirm = 0,
    Reject = 1,
    Cancel = 2,
}

/// <summary>
/// Metadata entry transmitted over the DTCP Preview Channel using Big-Endian WriteUtf framing.
/// </summary>
public sealed record DtcpPreviewItem(
    string FileName,
    string MimeTypeOrRelativePath,
    string Description,
    long FileSize,
    string ExtraTag);

/// <summary>
/// Summary of a completed, rejected, or cancelled DTCP session.
/// </summary>
public sealed record DtcpSessionResult(
    DtcpSessionState FinalState,
    int NegotiatedVersion,
    string SessionId,
    IReadOnlyList<DtcpPreviewItem> PreviewItems,
    int? NegotiatedDFilePort,
    IReadOnlyList<int> ReportedPercentages);

/// <summary>
/// Allows the active transfer delegate on the DTCP client to report progress or trigger graceful cancellation.
/// </summary>
public interface IDtcpClientTransferContext
{
    int DFileServerPort { get; }
    int NegotiatedVersion { get; }
    string SessionId { get; }
    Task ReportPercentAsync(int percent, CancellationToken cancellationToken = default);
    Task NotifyBatchFinishAsync(CancellationToken cancellationToken = default);
    Task RequestCancelAsync(CancellationToken cancellationToken = default);
}
