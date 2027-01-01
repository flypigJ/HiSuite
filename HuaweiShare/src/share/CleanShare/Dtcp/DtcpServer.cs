using System.Net;
using System.Net.Sockets;

namespace CleanShare.Dtcp;

/// <summary>
/// Dual-channel DTCP loopback receiver state machine managing Command and Preview TCP channels.
/// </summary>
public sealed class DtcpServer : IAsyncDisposable
{
    private readonly TcpListener _commandListener;
    private readonly TcpListener _previewListener;
    private readonly List<int> _reportedPercentages = [];
    private DtcpCommandStream? _activeCommandStream;
    private CancellationTokenSource? _transferAbortCts;
    private int _serverCancelInitiated;

    public int SupportedVersion { get; }
    public long AvailableSpaceBytes { get; set; } = long.MaxValue;
    public DtcpSessionState State { get; private set; } = DtcpSessionState.Idle;
    public int CommandPort { get; }
    public int PreviewPort { get; }
    public bool DfileFinishNotified { get; private set; }

    public Func<IReadOnlyList<DtcpPreviewItem>, CancellationToken, Task<DtcpAuthorizationDecision>>? AuthorizationHandler { get; set; }

    /// <summary>
    /// Starts a DFile receiver on 127.0.0.1 and returns both its bound port and a task representing the transfer execution.
    /// </summary>
    public Func<IReadOnlyList<DtcpPreviewItem>, CancellationToken, Task<(int DFilePort, Task TransferTask)>>? DFileServerStarter { get; set; }

    public Action<int>? OnProgressPercent { get; set; }

    public DtcpServer(int supportedVersion = DtcpProtocolConstants.Version800Number)
    {
        _ = DtcpProtocolConstants.FormatVersion(supportedVersion);
        SupportedVersion = supportedVersion;

        _commandListener = new TcpListener(IPAddress.Loopback, 0);
        _previewListener = new TcpListener(IPAddress.Loopback, 0);
        _commandListener.Start(1);
        _previewListener.Start(1);

        CommandPort = ((IPEndPoint)_commandListener.LocalEndpoint).Port;
        PreviewPort = ((IPEndPoint)_previewListener.LocalEndpoint).Port;
    }

    /// <summary>
    /// Initiates receiver-driven bidirectional cancellation (<c>cancel -&gt; cancelOK -&gt; cancelACK</c>)
    /// while a session is active.
    /// </summary>
    public async Task InitiateServerCancelAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _serverCancelInitiated, 1) != 0)
        {
            return;
        }

        _transferAbortCts?.Cancel();
        if (_activeCommandStream is not null)
        {
            await _activeCommandStream.WriteLineAsync(DtcpProtocolConstants.Cancel, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<DtcpSessionResult> AcceptAndRunSessionAsync(CancellationToken cancellationToken = default)
    {
        State = DtcpSessionState.Handshaking;
        using TcpClient commandClient = await _commandListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
        commandClient.NoDelay = true;
        using NetworkStream commandNetStream = commandClient.GetStream();
        DtcpCommandStream cmd = new(commandNetStream);
        _activeCommandStream = cmd;

        // 1. Handshake: Version + Session
        string clientVerLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        int clientVer = DtcpProtocolConstants.ParseVersion(clientVerLine);
        string clientSessionLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        string sessionId = DtcpProtocolConstants.ParseSessionId(clientSessionLine);

        int negotiatedVersion = Math.Min(clientVer, SupportedVersion);
        await cmd.WriteLineAsync(DtcpProtocolConstants.FormatVersion(SupportedVersion), cancellationToken).ConfigureAwait(false);
        await cmd.WriteLineAsync($"{DtcpProtocolConstants.SessionPrefix}{sessionId}", cancellationToken).ConfigureAwait(false);
        State = DtcpSessionState.Handshaked;

        // 2. Preview channel delivery
        IReadOnlyList<DtcpPreviewItem> previewItems;
        using (TcpClient previewClient = await _previewListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false))
        {
            previewClient.NoDelay = true;
            using NetworkStream previewStream = previewClient.GetStream();
            (string previewSessionId, IReadOnlyList<DtcpPreviewItem> items) =
                await DtcpPreviewCodec.ReadPreviewBatchAsync(previewStream, cancellationToken).ConfigureAwait(false);

            if (!string.Equals(previewSessionId, sessionId, StringComparison.Ordinal))
            {
                State = DtcpSessionState.Failed;
                throw new InvalidDataException(
                    $"Preview channel session '{previewSessionId}' did not match Command session '{sessionId}'.");
            }

            previewItems = items;
        }

        long requiredBytes = 0;
        foreach (DtcpPreviewItem item in previewItems)
        {
            requiredBytes = checked(requiredBytes + item.FileSize);
        }

        if (requiredBytes > AvailableSpaceBytes)
        {
            State = DtcpSessionState.InsufficientSpace;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, _reportedPercentages);
        }

        await cmd.WriteLineAsync(DtcpProtocolConstants.SpaceOk, cancellationToken).ConfigureAwait(false);
        await cmd.WriteLineAsync(DtcpProtocolConstants.PreviewOk, cancellationToken).ConfigureAwait(false);
        State = DtcpSessionState.PreviewDelivered;

        // 3. Receiver user decision
        DtcpAuthorizationDecision decision = AuthorizationHandler is not null
            ? await AuthorizationHandler(previewItems, cancellationToken).ConfigureAwait(false)
            : DtcpAuthorizationDecision.Confirm;

        if (decision == DtcpAuthorizationDecision.Reject)
        {
            await cmd.WriteLineAsync(DtcpProtocolConstants.Reject, cancellationToken).ConfigureAwait(false);
            string ack = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(ack, DtcpProtocolConstants.RejectOk, StringComparison.Ordinal))
            {
                State = DtcpSessionState.Failed;
                throw new InvalidDataException($"Expected '{DtcpProtocolConstants.RejectOk}', got '{ack}'.");
            }

            State = DtcpSessionState.Rejected;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, _reportedPercentages);
        }

        if (decision == DtcpAuthorizationDecision.Cancel)
        {
            Interlocked.Exchange(ref _serverCancelInitiated, 1);
            await cmd.WriteLineAsync(DtcpProtocolConstants.Cancel, cancellationToken).ConfigureAwait(false);
            await AwaitCancelOkAndSendAckAsync(cmd, cancellationToken).ConfigureAwait(false);
            State = DtcpSessionState.Cancelled;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, _reportedPercentages);
        }

        await cmd.WriteLineAsync(DtcpProtocolConstants.Confirm, cancellationToken).ConfigureAwait(false);
        State = DtcpSessionState.Authorized;

        // 4. High-speed DFile server bootstrap or early client cancel
        string portReqLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        if (string.Equals(portReqLine, DtcpProtocolConstants.Cancel, StringComparison.Ordinal))
        {
            await CompletePeerInitiatedCancelAsync(cmd, cancellationToken).ConfigureAwait(false);
            State = DtcpSessionState.Cancelled;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, _reportedPercentages);
        }

        if (!string.Equals(portReqLine, DtcpProtocolConstants.DfileCreateSocketServerPortReq, StringComparison.Ordinal) &&
            !string.Equals(portReqLine, DtcpProtocolConstants.DfileCreateSocketServerReq, StringComparison.Ordinal))
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Expected DFile server port request, got '{portReqLine}'.");
        }

        using CancellationTokenSource linkedTransferCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _transferAbortCts = linkedTransferCts;

        int dfilePort = 0;
        Task dfileTask = Task.CompletedTask;
        if (DFileServerStarter is not null)
        {
            (dfilePort, dfileTask) = await DFileServerStarter(previewItems, linkedTransferCts.Token).ConfigureAwait(false);
        }

        await cmd.WriteLineAsync($"{DtcpProtocolConstants.DfileStartServerOkPrefix}{dfilePort}", cancellationToken).ConfigureAwait(false);
        State = DtcpSessionState.Transferring;

        // 5. Command loop until FINISH -> finishOK or bidirectional cancel
        while (true)
        {
            string line = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);

            if (line.StartsWith(DtcpProtocolConstants.DfilePercentPrefix, StringComparison.Ordinal))
            {
                if (int.TryParse(line.AsSpan(DtcpProtocolConstants.DfilePercentPrefix.Length), out int pct))
                {
                    int clamped = Math.Clamp(pct, 0, 100);
                    _reportedPercentages.Add(clamped);
                    OnProgressPercent?.Invoke(clamped);
                }
                continue;
            }

            if (string.Equals(line, DtcpProtocolConstants.DfileBatchFinishOk, StringComparison.Ordinal))
            {
                continue;
            }

            if (string.Equals(line, DtcpProtocolConstants.DfileFinishOk, StringComparison.Ordinal))
            {
                DfileFinishNotified = true;
                continue;
            }

            if (string.Equals(line, DtcpProtocolConstants.Finish, StringComparison.Ordinal))
            {
                await dfileTask.ConfigureAwait(false);
                await cmd.WriteLineAsync(DtcpProtocolConstants.FinishOk, cancellationToken).ConfigureAwait(false);
                State = DtcpSessionState.Completed;
                return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, dfilePort, _reportedPercentages);
            }

            if (string.Equals(line, DtcpProtocolConstants.Cancel, StringComparison.Ordinal))
            {
                linkedTransferCts.Cancel();
                await ObserveCancelledTransferAsync(dfileTask).ConfigureAwait(false);
                await CompletePeerInitiatedCancelAsync(cmd, cancellationToken).ConfigureAwait(false);
                State = DtcpSessionState.Cancelled;
                return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, dfilePort, _reportedPercentages);
            }

            if (string.Equals(line, DtcpProtocolConstants.CancelOk, StringComparison.Ordinal) &&
                Volatile.Read(ref _serverCancelInitiated) == 1)
            {
                await ObserveCancelledTransferAsync(dfileTask).ConfigureAwait(false);
                await cmd.WriteLineAsync(DtcpProtocolConstants.CancelAck, cancellationToken).ConfigureAwait(false);
                State = DtcpSessionState.Cancelled;
                return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, dfilePort, _reportedPercentages);
            }

            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Unexpected DTCP command line during transfer: '{line}'.");
        }
    }

    private static async Task AwaitCancelOkAndSendAckAsync(DtcpCommandStream cmd, CancellationToken cancellationToken)
    {
        while (true)
        {
            string reply = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
            if (string.Equals(reply, DtcpProtocolConstants.CancelOk, StringComparison.Ordinal))
            {
                await cmd.WriteLineAsync(DtcpProtocolConstants.CancelAck, cancellationToken).ConfigureAwait(false);
                return;
            }
        }
    }

    private static async Task CompletePeerInitiatedCancelAsync(DtcpCommandStream cmd, CancellationToken cancellationToken)
    {
        await cmd.WriteLineAsync(DtcpProtocolConstants.CancelOk, cancellationToken).ConfigureAwait(false);
        string ack = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        if (!string.Equals(ack, DtcpProtocolConstants.CancelAck, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected '{DtcpProtocolConstants.CancelAck}', got '{ack}'.");
        }
    }

    private static async Task ObserveCancelledTransferAsync(Task transferTask)
    {
        try
        {
            await transferTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }
    }

    public ValueTask DisposeAsync()
    {
        _transferAbortCts?.Dispose();
        _commandListener.Stop();
        _previewListener.Stop();
        return ValueTask.CompletedTask;
    }
}
