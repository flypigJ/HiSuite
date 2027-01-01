// One read-only query on an authenticated link. Other BR messages must neither
// restart its deadline nor cause a second reader to consume the reply.
internal sealed class InterfaceQuery(CancellationToken token)
{
    private readonly Task retry = Task.Delay(TimeSpan.FromSeconds(3), token);
    private readonly Task deadline = Task.Delay(TimeSpan.FromSeconds(10), token);
    private bool retried;

    internal Task NextWake => retried ? deadline : retry;

    internal bool ShouldRepeat(bool readCompleted)
    {
        token.ThrowIfCancellationRequested();
        if (deadline.IsCompleted) throw new TimeoutException("Phone did not answer the Wi-Fi Direct interface query.");
        if (readCompleted || retried || !retry.IsCompleted) return false;
        retried = true;
        return true;
    }
}
