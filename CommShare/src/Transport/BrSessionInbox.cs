using System.Security.Cryptography;
using System.Threading.Channels;

namespace HwCommShare.Independent;

/// <summary>One bounded module13 queue, fed by the sole physical BR reader. It never owns the socket.</summary>
public sealed class BrSessionInbox : ISessionProbeTransport, IDisposable
{
    public const int Capacity=16,MaximumFrameBytes=65536;
    private readonly ISessionProbeTransport physical;
    private readonly Channel<ConnectionFrame> frames=Channel.CreateBounded<ConnectionFrame>(new BoundedChannelOptions(Capacity){SingleReader=true,SingleWriter=true,FullMode=BoundedChannelFullMode.Wait,AllowSynchronousContinuations=false});
    private int disposed,reading,initialVerified;private long posted,received;
    public BrSessionInbox(ISessionProbeTransport physical)
    {ArgumentNullException.ThrowIfNull(physical);if(physical is BrSessionInbox)throw new ArgumentException("Cannot nest BR inboxes.");this.physical=physical;}
    public long PostedFrames=>Interlocked.Read(ref posted);
    public long ReceivedFrames=>Interlocked.Read(ref received);
    public bool InitialTcpDirectVerified=>Volatile.Read(ref disposed)==0&&Volatile.Read(ref initialVerified)==1;
    // Only the real TCP-direct open validator (or linked synthetic validation) may set this gate.
    internal void ConfirmInitialTcpDirect(){ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);Volatile.Write(ref initialVerified,1);}
    internal void EndInitialTcpDirect()=>Volatile.Write(ref initialVerified,0);
    public void Post(ConnectionFrame frame)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
        if(frame.Module!=13||frame.Payload.Length==0||frame.Payload.Length>MaximumFrameBytes)throw new InvalidDataException("Invalid routed BR frame.");
        if(!frames.Writer.TryWrite(frame))throw new IOException("BR session inbox is full or completed.");
        Interlocked.Increment(ref posted);
    }
    public async Task<ConnectionFrame> ReadFrameAsync(TimeSpan timeout,CancellationToken cancellationToken=default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
        if(timeout<=TimeSpan.Zero)throw new ArgumentOutOfRangeException(nameof(timeout));
        if(Interlocked.CompareExchange(ref reading,1,0)!=0)throw new InvalidOperationException("A BR inbox permits only one pending reader.");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);deadline.CancelAfter(timeout);
        try{var frame=await frames.Reader.ReadAsync(deadline.Token);Interlocked.Increment(ref received);return frame;}
        catch(ChannelClosedException e){throw new EndOfStreamException("BR dispatcher completed its routed inbox.",e);}
        catch(OperationCanceledException)when(!cancellationToken.IsCancellationRequested){throw new TimeoutException("Routed BR read timed out.");}
        finally{Volatile.Write(ref reading,0);}
    }
    public Task WriteFrameAsync(ConnectionFrame frame,TimeSpan timeout,CancellationToken cancellationToken=default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
        if(frame.Module!=13)throw new InvalidDataException("Routed state machine may write only module13.");
        return physical.WriteFrameAsync(frame,timeout,cancellationToken);
    }
    // Shared writer counters may include simultaneous link/control writes, not isolated channel statistics.
    public RfcommWriteStatistics GetWriteStatistics()=>physical.GetWriteStatistics();
    public void Complete()=>frames.Writer.TryComplete();
    public void Dispose()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;frames.Writer.TryComplete();
        while(frames.Reader.TryRead(out var frame))CryptographicOperations.ZeroMemory(frame.Payload);
        // Do not dispose/cancel the physical BR stream or its sole pending reader.
    }
}
