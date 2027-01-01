using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HwCommShare.Independent;

/// <summary>One validated application byte stream. The owning accepted-client scope clears its key.</summary>
public sealed class DirectByteSession : IDisposable, IApplicationByteSession
{
    private readonly Stream stream;private readonly byte[] key;private readonly SemaphoreSlim writer=new(1,1);
    private int sequence,disposed,reading,failed;
    internal DirectByteSession(Stream stream,TcpDirectProtocol.IncomingOpen opened)
    {this.stream=stream;key=opened.ApplicationKey;SessionName=opened.SessionName;Mtu=opened.Mtu;PeerRequestedUk=opened.PeerRequestedUk;OfferedCapabilities=opened.OfferedCapabilities;}
    public string SessionName{get;}
    public ApplicationTransport Transport=>ApplicationTransport.TcpDirect;
    public int Mtu{get;}
    public bool PeerRequestedUk{get;}
    public int OfferedCapabilities{get;}
    private async Task WriteAsync(int sequence,int flag,ReadOnlyMemory<byte> data,CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0||Volatile.Read(ref failed)!=0,this);if(data.Length>Mtu)throw new InvalidDataException("Application bytes exceed negotiated MTU.");
        await writer.WaitAsync(token);byte[] packet=[];
        try{packet=TcpDirectDataCodec.Encode(key,sequence,flag,data.Span);await stream.WriteAsync(packet,token);await stream.FlushAsync(token);}
        catch{Volatile.Write(ref failed,1);throw;}
        finally{CryptographicOperations.ZeroMemory(packet);writer.Release();}
    }
    public Task SendAsync(ReadOnlyMemory<byte> data,CancellationToken token)
    {int next=Interlocked.Add(ref sequence,2);if(next<=0)throw new InvalidOperationException("Application sequence exhausted.");return WriteAsync(next,0,data,token);}
    public async Task<byte[]> ReceiveAsync(CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0||Volatile.Read(ref failed)!=0,this);
        if(Interlocked.CompareExchange(ref reading,1,0)!=0)throw new InvalidOperationException("Only one reader may own an application stream.");
        byte[]? payload=null;
        try
        {
            var packet=await TcpDirectDataCodec.ReadAsync(stream,key,token);payload=packet.Payload;
            if(payload.Length>Mtu||packet.Flag==1)throw new InvalidDataException("Unexpected direct application packet or ACK.");
            if(packet.Flag==2){byte[] ack=new byte[4];BinaryPrimitives.WriteInt32BigEndian(ack,packet.Sequence);await WriteAsync(packet.Sequence,1,ack,token);}
            return payload;
        }
        catch{Volatile.Write(ref failed,1);if(payload is not null)CryptographicOperations.ZeroMemory(payload);throw;}
        finally{Volatile.Write(ref reading,0);}
    }
    public void Dispose(){if(Interlocked.Exchange(ref disposed,1)!=0)return;CryptographicOperations.ZeroMemory(key);writer.Dispose();}
}
