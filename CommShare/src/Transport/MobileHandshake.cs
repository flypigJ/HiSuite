using System.Buffers.Binary;

namespace HwCommShare.Independent;

internal sealed class MobileHandshake
{
    private readonly TaskCompletionSource<string?> decision = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource initialClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal ushort? Result { get; private set; }
    internal bool Pending => !decision.Task.IsCompleted;
    internal bool AdmitSignal() => decision.TrySetResult(null);
    internal void InitialClosed() => initialClosed.TrySetResult();

    internal void Observe(ReadOnlySpan<byte> frame)
    {
        if (frame.Length != 38 || BinaryPrimitives.ReadUInt32LittleEndian(frame[12..]) != 0 ||
            BinaryPrimitives.ReadUInt32LittleEndian(frame[16..]) != 18 ||
            BinaryPrimitives.ReadUInt16LittleEndian(frame[20..]) != 2) return;

        Result = BinaryPrimitives.ReadUInt16LittleEndian(frame[24..]);
        if (Result != 0) decision.TrySetResult("mobile-rejected");
    }

    internal async Task<string?> WaitAsync(CancellationToken token, TimeSpan? limit = null, TimeSpan? grace = null)
    {
        // A phone may open signal independently, including after the initial session closes.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(limit ?? TimeSpan.FromSeconds(12));
        try
        {
            var first = await Task.WhenAny(decision.Task, initialClosed.Task).WaitAsync(deadline.Token);
            if (first == initialClosed.Task)
                return await decision.Task.WaitAsync(grace ?? TimeSpan.FromSeconds(5), deadline.Token);
            return await decision.Task;
        }
        catch (TimeoutException) { }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        token.ThrowIfCancellationRequested();
        decision.TrySetResult("mobile-timeout");
        return await decision.Task;
    }
}
