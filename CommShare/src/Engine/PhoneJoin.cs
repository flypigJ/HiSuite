internal sealed class PhoneJoin
{
    private readonly TaskCompletionSource confirmed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // The BR join result and the P2P handshake arrive on independent sockets.
    internal void Confirm() => confirmed.TrySetResult();

    internal Task WaitAsync(CancellationToken token) => confirmed.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
}
