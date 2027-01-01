namespace HwCommShare.Independent;

/// <summary>Validated byte messages on one owned application session; no transport framing or key escapes.</summary>
public enum ApplicationTransport{BrProxy,TcpDirect}

public interface IApplicationByteSession
{
    string SessionName{get;}
    ApplicationTransport Transport{get;}
    int Mtu{get;}
    Task SendAsync(ReadOnlyMemory<byte> data,CancellationToken token);
    Task<byte[]> ReceiveAsync(CancellationToken token);
}
