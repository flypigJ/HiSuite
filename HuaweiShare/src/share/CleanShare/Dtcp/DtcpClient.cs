using System.Net;
using System.Net.Sockets;

namespace CleanShare.Dtcp;

/// <summary>
/// Dual-channel DTCP loopback sender state machine managing version negotiation,
/// preview batch delivery, confirmation/rejection, cancellation, and DFile server handoff.
/// </summary>
public sealed class DtcpClient
{
    public int ClientVersion { get; }
    public DtcpSessionState State { get; private set; } = DtcpSessionState.Idle;

    public DtcpClient(int clientVersion = DtcpProtocolConstants.Version800Number)
    {
        _ = DtcpProtocolConstants.FormatVersion(clientVersion);
        ClientVersion = clientVersion;
    }

    public async Task<DtcpSessionResult> RunSessionAsync(
        int commandPort,
        int previewPort,
        string sessionId,
        IReadOnlyList<DtcpPreviewItem> previewItems,
        Func<IDtcpClientTransferContext, CancellationToken, Task>? transferDelegate = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(previewItems);

        List<int> reportedPercentages = [];
        State = DtcpSessionState.Handshaking;

        using TcpClient commandTcp = new();
        commandTcp.NoDelay = true;
        await commandTcp.ConnectAsync(IPAddress.Loopback, commandPort, cancellationToken).ConfigureAwait(false);
        using NetworkStream commandStream = commandTcp.GetStream();
        DtcpCommandStream cmd = new(commandStream);

        // 1. Handshake
        await cmd.WriteLineAsync(DtcpProtocolConstants.FormatVersion(ClientVersion), cancellationToken).ConfigureAwait(false);
        await cmd.WriteLineAsync($"{DtcpProtocolConstants.SessionPrefix}{sessionId}", cancellationToken).ConfigureAwait(false);

        string serverVerLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        int serverVer = DtcpProtocolConstants.ParseVersion(serverVerLine);
        string serverSessionLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        string echoedSession = DtcpProtocolConstants.ParseSessionId(serverSessionLine);

        if (!string.Equals(echoedSession, sessionId, StringComparison.Ordinal))
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Server echoed mismatched Session '{echoedSession}', expected '{sessionId}'.");
        }

        int negotiatedVersion = Math.Min(ClientVersion, serverVer);
        State = DtcpSessionState.Handshaked;

        // 2. Deliver preview manifest on Preview Channel
        using (TcpClient previewTcp = new())
        {
            previewTcp.NoDelay = true;
            await previewTcp.ConnectAsync(IPAddress.Loopback, previewPort, cancellationToken).ConfigureAwait(false);
            using NetworkStream previewStream = previewTcp.GetStream();
            await DtcpPreviewCodec.WritePreviewBatchAsync(previewStream, sessionId, previewItems, cancellationToken).ConfigureAwait(false);
        }

        // Expect spaceOK and previewOK (or EOF if space insufficient)
        string? spaceLine = await cmd.ReadLineAsync(cancellationToken).ConfigureAwait(false);
        if (spaceLine is null)
        {
            State = DtcpSessionState.InsufficientSpace;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, reportedPercentages);
        }

        if (!string.Equals(spaceLine, DtcpProtocolConstants.SpaceOk, StringComparison.Ordinal))
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Expected '{DtcpProtocolConstants.SpaceOk}', got '{spaceLine}'.");
        }

        string previewOkLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        if (!string.Equals(previewOkLine, DtcpProtocolConstants.PreviewOk, StringComparison.Ordinal))
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Expected '{DtcpProtocolConstants.PreviewOk}', got '{previewOkLine}'.");
        }

        State = DtcpSessionState.PreviewDelivered;

        // 3. Await confirm / reject / cancel
        string decisionLine = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        if (string.Equals(decisionLine, DtcpProtocolConstants.Reject, StringComparison.Ordinal))
        {
            await cmd.WriteLineAsync(DtcpProtocolConstants.RejectOk, cancellationToken).ConfigureAwait(false);
            State = DtcpSessionState.Rejected;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, reportedPercentages);
        }

        if (string.Equals(decisionLine, DtcpProtocolConstants.Cancel, StringComparison.Ordinal))
        {
            await cmd.WriteLineAsync(DtcpProtocolConstants.CancelOk, cancellationToken).ConfigureAwait(false);
            string ack = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(ack, DtcpProtocolConstants.CancelAck, StringComparison.Ordinal))
            {
                State = DtcpSessionState.Failed;
                throw new InvalidDataException($"Expected '{DtcpProtocolConstants.CancelAck}', got '{ack}'.");
            }

            State = DtcpSessionState.Cancelled;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, reportedPercentages);
        }

        if (!string.Equals(decisionLine, DtcpProtocolConstants.Confirm, StringComparison.Ordinal))
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Unexpected authorization decision '{decisionLine}'.");
        }

        State = DtcpSessionState.Authorized;

        // 4. Request DFile dynamic server port
        await cmd.WriteLineAsync(DtcpProtocolConstants.DfileCreateSocketServerPortReq, cancellationToken).ConfigureAwait(false);
        string portReply = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
        if (string.Equals(portReply, DtcpProtocolConstants.Cancel, StringComparison.Ordinal))
        {
            await cmd.WriteLineAsync(DtcpProtocolConstants.CancelOk, cancellationToken).ConfigureAwait(false);
            string ack = await cmd.ReadRequiredLineAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(ack, DtcpProtocolConstants.CancelAck, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"Expected '{DtcpProtocolConstants.CancelAck}', got '{ack}'.");
            }

            State = DtcpSessionState.Cancelled;
            return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, null, reportedPercentages);
        }

        if (!portReply.StartsWith(DtcpProtocolConstants.DfileStartServerOkPrefix, StringComparison.Ordinal) ||
            !int.TryParse(portReply.AsSpan(DtcpProtocolConstants.DfileStartServerOkPrefix.Length), out int dfilePort) ||
            dfilePort is < 0 or > 65535)
        {
            State = DtcpSessionState.Failed;
            throw new InvalidDataException($"Invalid DFile server port response: '{portReply}'.");
        }

        State = DtcpSessionState.Transferring;

        // 5. Execute high-speed transfer while monitoring Command Channel for cancel / finishOK
        using CancellationTokenSource transferAbortCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        ClientTransferContext context = new(dfilePort, negotiatedVersion, sessionId, cmd, reportedPercentages, transferAbortCts);

        Task<DtcpSessionState> commandMonitorTask = MonitorServerCommandsDuringTransferAsync(cmd, context, transferAbortCts, cancellationToken);

        try
        {
            if (transferDelegate is not null)
            {
                await transferDelegate(context, transferAbortCts.Token).ConfigureAwait(false);
            }

            if (!context.ClientCancelInitiated && !transferAbortCts.IsCancellationRequested)
            {
                await cmd.WriteLineAsync(DtcpProtocolConstants.DfileFinishOk, cancellationToken).ConfigureAwait(false);
                await cmd.WriteLineAsync(DtcpProtocolConstants.Finish, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Aborted due to protocol-level cancel from client or server.
        }

        DtcpSessionState finalState = await commandMonitorTask.ConfigureAwait(false);
        State = finalState;
        return new DtcpSessionResult(State, negotiatedVersion, sessionId, previewItems, dfilePort, reportedPercentages);
    }

    private static async Task<DtcpSessionState> MonitorServerCommandsDuringTransferAsync(
        DtcpCommandStream cmd,
        ClientTransferContext context,
        CancellationTokenSource transferAbortCts,
        CancellationToken outerCt)
    {
        while (true)
        {
            string line = await cmd.ReadRequiredLineAsync(outerCt).ConfigureAwait(false);

            if (string.Equals(line, DtcpProtocolConstants.FinishOk, StringComparison.Ordinal))
            {
                return DtcpSessionState.Completed;
            }

            if (string.Equals(line, DtcpProtocolConstants.Cancel, StringComparison.Ordinal))
            {
                transferAbortCts.Cancel();
                await cmd.WriteLineAsync(DtcpProtocolConstants.CancelOk, outerCt).ConfigureAwait(false);
                string ack = await cmd.ReadRequiredLineAsync(outerCt).ConfigureAwait(false);
                if (!string.Equals(ack, DtcpProtocolConstants.CancelAck, StringComparison.Ordinal))
                {
                    throw new InvalidDataException($"Expected '{DtcpProtocolConstants.CancelAck}', got '{ack}'.");
                }

                return DtcpSessionState.Cancelled;
            }

            if (string.Equals(line, DtcpProtocolConstants.CancelOk, StringComparison.Ordinal) && context.ClientCancelInitiated)
            {
                await cmd.WriteLineAsync(DtcpProtocolConstants.CancelAck, outerCt).ConfigureAwait(false);
                return DtcpSessionState.Cancelled;
            }

            throw new InvalidDataException($"Unexpected command from DTCP server during transfer: '{line}'.");
        }
    }

    private sealed class ClientTransferContext(
        int dfileServerPort,
        int negotiatedVersion,
        string sessionId,
        DtcpCommandStream commandStream,
        List<int> reportedPercentages,
        CancellationTokenSource transferAbortCts) : IDtcpClientTransferContext
    {
        private int _cancelSent;

        public int DFileServerPort { get; } = dfileServerPort;
        public int NegotiatedVersion { get; } = negotiatedVersion;
        public string SessionId { get; } = sessionId;
        public bool ClientCancelInitiated => Volatile.Read(ref _cancelSent) == 1;

        public async Task ReportPercentAsync(int percent, CancellationToken cancellationToken = default)
        {
            int clamped = Math.Clamp(percent, 0, 100);
            reportedPercentages.Add(clamped);
            await commandStream.WriteLineAsync($"{DtcpProtocolConstants.DfilePercentPrefix}{clamped}", cancellationToken).ConfigureAwait(false);
        }

        public Task NotifyBatchFinishAsync(CancellationToken cancellationToken = default)
            => commandStream.WriteLineAsync(DtcpProtocolConstants.DfileBatchFinishOk, cancellationToken);

        public async Task RequestCancelAsync(CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref _cancelSent, 1) == 0)
            {
                transferAbortCts.Cancel();
                await commandStream.WriteLineAsync(DtcpProtocolConstants.Cancel, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
