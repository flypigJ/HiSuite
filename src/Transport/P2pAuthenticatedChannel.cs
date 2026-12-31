using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>One post-auth P2P control reader. Its key is borrowed only until the paired continuation exits.</summary>
public sealed class P2pAuthenticatedChannel : IAsyncDisposable
{
    private sealed record Pending(long Sequence,TaskCompletionSource<TcpDirectProtocol.EndpointReply> Completion);
    private readonly Stream stream;private readonly ReadOnlyMemory<byte> key;private readonly long authSequence;
    private readonly P2pAuthRole role;private readonly IPAddress local,peer;private readonly int businessPort,uid;
    private readonly SemaphoreSlim writer=new(1,1),requestGate=new(1,1);
    private readonly CancellationTokenSource life;private readonly Task pump;private readonly ConcurrentQueue<object> events=new();
    private Pending? pending;private long nextOuter,linkTransfer;private int disposed;private readonly OwnedP2pLinkLease? linkLease;
    public IReadOnlyList<object> Events=>events.ToArray();
    public Task Completion=>pump;
    public P2pAuthenticatedChannel(P2pAuthenticatedContext context,TcpListener boundBusinessListener,int uid,CancellationToken token,OwnedP2pLinkLease? linkLease=null)
        :this(context.Stream,context.Key,context.AuthSequence,context.LocalRole,context.NextOuterSequence,BoundAddress(boundBusinessListener),context.PeerAddress,((IPEndPoint)boundBusinessListener.LocalEndpoint).Port,uid,token,linkLease){}
    private static IPAddress BoundAddress(TcpListener listener)
    {
        if(!listener.Server.IsBound||listener.LocalEndpoint is not IPEndPoint endpoint)throw new InvalidOperationException("A real business listener must be bound before P2P endpoint service.");
        TcpDirectProtocol.ValidateAddress(endpoint.Address);return endpoint.Address;
    }
    // Trusted core constructor also permits linked in-memory validation, without opening a real device.
    internal P2pAuthenticatedChannel(Stream stream,ReadOnlyMemory<byte> key,long authSequence,P2pAuthRole role,long nextOuter,IPAddress local,IPAddress peer,int businessPort,int uid,CancellationToken token,OwnedP2pLinkLease? linkLease=null)
    {
        if(key.Length is not(16 or 32)||authSequence==0||!P2pAuthSequence.IsOwn(role,nextOuter)||businessPort is <1 or >65535||uid<0)throw new ArgumentException("Invalid authenticated P2P context.");
        TcpDirectProtocol.ValidateAddress(local);TcpDirectProtocol.ValidateAddress(peer);if(local.Equals(peer))throw new InvalidDataException("P2P peers cannot share an address.");
        this.stream=stream;this.key=key;this.authSequence=authSequence;this.role=role;this.nextOuter=nextOuter;this.local=local;this.peer=peer;this.businessPort=businessPort;this.uid=uid;this.linkLease=linkLease;
        life=CancellationTokenSource.CreateLinkedTokenSource(token);pump=PumpAsync();
    }
    private async Task SendAsync(int module,long transfer,int flag,byte[] json,CancellationToken token)
    {
        byte[] cipher=[];
        try
        {
            cipher=SoftBusSessionCipher.Encrypt(key.Span,authSequence,json);await writer.WaitAsync(token);
            try{long sequence=nextOuter;nextOuter=checked(nextOuter+2);await P2pTcpAuthenticationServer.WriteAsync(stream,new(14,sequence,3,SoftBusFrames.EncodeAuthentication(new(0xFFFF0004,module,transfer,flag,cipher))),token);}
            finally{writer.Release();}
        }
        finally{CryptographicOperations.ZeroMemory(json);CryptographicOperations.ZeroMemory(cipher);}
    }
    public async Task<TcpDirectProtocol.EndpointReply> RequestEndpointAsync(CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token,life.Token);deadline.CancelAfter(TimeSpan.FromSeconds(10));
        await requestGate.WaitAsync(deadline.Token);Pending? owned=null;
        try
        {
            if(pump.IsCompleted)await pump;
            long transfer=System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(RandomNumberGenerator.GetBytes(8))&0x3FFFFFFFFFFFFFFE;transfer+=2;
            owned=new(transfer,new(TaskCreationOptions.RunContinuationsAsynchronously));
            if(Interlocked.CompareExchange(ref pending,owned,null)is not null)throw new InvalidOperationException("An endpoint request is already pending.");
            await SendAsync(16,transfer,0,TcpDirectProtocol.CreateEndpointRequest(local,businessPort,peer,uid),deadline.Token);
            return await owned.Completion.Task.WaitAsync(deadline.Token);
        }
        finally{if(owned is not null)Interlocked.CompareExchange(ref pending,null,owned);requestGate.Release();}
    }
    private async Task PumpAsync()
    {
        try
        {
            for(int count=0;count<256;count++)
            {
                var outer=await P2pTcpAuthenticationServer.ReadAsync(stream,life.Token);
                if(outer.Module!=14||outer.Flag!=3||!P2pAuthSequence.IsPeer(role,outer.Sequence))throw new InvalidDataException("Invalid post-auth P2P transport role.");
                var inner=SoftBusFrames.DecodeAuthentication(outer.Payload);
                if(inner.DataType!=0xFFFF0004||inner.Sequence<0||inner.Flag is <0 or >1)throw new InvalidDataException("Invalid post-auth P2P control frame.");
                byte[] plain=SoftBusSessionCipher.Decrypt(key.Span,authSequence,inner.Payload);
                try
                {
                    if(inner.Module==16&&inner.Flag==0)
                    {
                        _=TcpDirectProtocol.ParseEndpointRequest(plain,peer,local);
                        await SendAsync(16,inner.Sequence,1,TcpDirectProtocol.CreateEndpointReply(local,businessPort,uid),life.Token);
                        events.Enqueue(new{kind="PeerEndpointRequestServed",module=16,actualBusinessPort=businessPort});
                    }
                    else if(inner.Module==16&&inner.Flag==1)
                    {
                        var request=Volatile.Read(ref pending);
                        if(request is null||request.Sequence!=inner.Sequence)throw new InvalidDataException("Unmatched authenticated P2P endpoint reply.");
                        try{var endpoint=TcpDirectProtocol.ParseEndpointReply(plain,peer);if(!request.Completion.TrySetResult(endpoint))throw new InvalidDataException("Duplicate endpoint completion.");}
                        catch(Exception e)when(e is TcpDirectProtocol.PeerRejectedException or InvalidDataException or JsonException or NotSupportedException){request.Completion.TrySetException(e);if(e is not TcpDirectProtocol.PeerRejectedException)throw;}
                        events.Enqueue(new{kind="OwnEndpointRequestCompleted",module=16});
                    }
                    else if(inner.Module==15&&inner.Flag==0)
                    {
                        ReadOnlyMemory<byte> json=plain;if(json.Span[^1]==0)json=json[..^1];using var document=JsonDocument.Parse(json);
                        var root=document.RootElement;
                        var names=new HashSet<string>(StringComparer.Ordinal);foreach(var property in root.EnumerateObject())if(!names.Add(property.Name))throw new InvalidDataException("Duplicate link-control field.");
                        int command=root.GetProperty("KEY_COMMAND_TYPE").GetInt32();events.Enqueue(new{kind="LegacyP2pCommandReceived",command});
                        if(command==13)
                        {if(root.GetProperty("KEY_IP").GetString()!=peer.ToString())throw new InvalidDataException("Repeated link handshake changed the authenticated address.");events.Enqueue(new{kind="RepeatedPairedLinkHandshakeObserved"});}
                        else if(command is 12 or 5)
                        {
                            if(linkLease is null)throw new NotSupportedException("No owned group lease was registered for reuse.");
                            if (!linkLease.TryHandle(root, out var reply))
                                throw new InvalidDataException("Reuse request does not match the live authenticated link.");
                            if(reply is not null)await SendAsync(15,Interlocked.Increment(ref linkTransfer),0,reply,life.Token);
                            events.Enqueue(new{kind="OwnedGroupLeaseUpdated",command,remoteUseRetained=linkLease.RemoteUseRetained});
                        }
                        else throw new NotSupportedException("Unsupported post-auth P2P link message.");
                    }
                    else throw new NotSupportedException("Unsupported post-auth P2P module.");
                }
                finally{CryptographicOperations.ZeroMemory(plain);}
            }
            throw new InvalidDataException("P2P control event limit reached.");
        }
        catch(Exception e){Volatile.Read(ref pending)?.Completion.TrySetException(e);throw;}
    }
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;life.Cancel();
        try{await pump;}catch(Exception e){events.Enqueue(new{kind="ControlPumpStopped",reason=e.GetType().Name});}
        finally{await requestGate.WaitAsync();requestGate.Release();life.Dispose();writer.Dispose();requestGate.Dispose();}
    }
}
