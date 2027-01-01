using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace HwCommShare.Independent;

/// <summary>Real peer-bound incoming business service. No app is admitted until its controller allows that session.</summary>
public sealed class TcpDirectBusinessService : IAsyncDisposable
{
    private readonly TcpListener listener;private readonly P2pAuthenticatedContext auth;private readonly ReadOnlyMemory<byte> alternateBrKey;private readonly long alternateBrAuthSequence;
    private readonly string ownUuid,peerUuid;
    private readonly int pid,uid;private readonly Func<string,bool> admit;private readonly Func<DirectByteSession,CancellationToken,Task> handler;
    private readonly CancellationTokenSource life;private readonly SemaphoreSlim slots=new(4,4);private readonly Task accept;
    private readonly ConcurrentDictionary<long,Task> active=new();private readonly ConcurrentQueue<object> events=new();
    private long nextId;private int disposed;
    public IReadOnlyList<object> Events=>events.ToArray();public Task Completion=>accept;
    public TcpDirectBusinessService(TcpListener actualBoundListener,P2pAuthenticatedContext auth,string ownUuid,string peerUuid,int pid,int uid,
        Func<string,bool> admit,Func<DirectByteSession,CancellationToken,Task> handler,CancellationToken token,
        ReadOnlyMemory<byte> alternateBrKey=default,long alternateBrAuthSequence=0)
    {
        if(!actualBoundListener.Server.IsBound||actualBoundListener.LocalEndpoint is not IPEndPoint local)throw new InvalidOperationException("Business socket must already be listening.");
        TcpDirectProtocol.ValidateAddress(local.Address);this.listener=actualBoundListener;this.auth=auth;this.alternateBrKey=alternateBrKey;this.alternateBrAuthSequence=alternateBrAuthSequence;
        this.ownUuid=ownUuid;this.peerUuid=peerUuid;this.pid=pid;this.uid=uid;this.admit=admit;this.handler=handler;
        life=CancellationTokenSource.CreateLinkedTokenSource(token);accept=AcceptAsync();
    }
    private void Record(object entry){events.Enqueue(entry);while(events.Count>128)events.TryDequeue(out _);}
    internal static void ValidatePeer(IPAddress actual,IPAddress expected)
    {if(!actual.Equals(expected))throw new InvalidDataException("Business socket is not from the authenticated P2P peer.");}
    private async Task AcceptAsync()
    {
        while(!life.IsCancellationRequested)
        {
            TcpClient client=await listener.AcceptTcpClientAsync(life.Token);
            try{ValidatePeer(((IPEndPoint)client.Client.RemoteEndPoint!).Address,auth.PeerAddress);}
            catch(InvalidDataException){client.Dispose();Record(new{kind="UnrelatedTcpPeerRejected"});continue;}
            try{await slots.WaitAsync(life.Token);}catch{client.Dispose();throw;}
            long id=Interlocked.Increment(ref nextId);var complete=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);active[id]=complete.Task;
            _=ServeAsync(id,client,complete);
        }
    }
    private async Task ServeAsync(long id,TcpClient client,TaskCompletionSource complete)
    {
        try
        {
            client.NoDelay=true;Record(new{kind="AuthenticatedPeerBusinessTcpAccepted"});
            await RunAcceptedStreamAsync(client.GetStream(),auth.Key,auth.AuthSequence,auth.LocalRole,ownUuid,peerUuid,pid,uid,admit,async(session,token)=>
            {Record(new{kind="IncomingDirectApplicationOpened",session.SessionName,session.Mtu,session.PeerRequestedUk,session.OfferedCapabilities,negotiatedCapabilities=TcpDirectProtocol.SupportedChannelCapabilities});await handler(session,token);},life.Token,frame=>Record(new{kind="IncomingDirectOpenHeader",frame.Module,frame.Flag,authServerSideBit=frame.Sequence&1,bytes=frame.Payload.Length}),alternateBrKey,alternateBrAuthSequence);
        }
        catch(Exception e){Record(new{kind="IncomingDirectApplicationStopped",reason=e.GetType().Name,method=e.TargetSite?.Name,protocolReason=e.TargetSite?.DeclaringType==typeof(TcpDirectProtocol)?e.Message:null});}
        finally{client.Dispose();slots.Release();complete.TrySetResult();active.TryRemove(id,out _);}
    }
    internal static async Task RunAcceptedStreamAsync(Stream stream,ReadOnlyMemory<byte> key,long authSequence,P2pAuthRole localRole,string ownUuid,string peerUuid,int pid,int uid,
        Func<string,bool> admit,Func<DirectByteSession,CancellationToken,Task> handler,CancellationToken token,Action<ConnectionFrame>? observeOpen=null,
        ReadOnlyMemory<byte> alternateBrKey=default,long alternateBrAuthSequence=0)
    {
        using var handshake=CancellationTokenSource.CreateLinkedTokenSource(token);handshake.CancelAfter(TimeSpan.FromSeconds(10));
        var frame=await P2pTcpAuthenticationServer.ReadAsync(stream,handshake.Token);observeOpen?.Invoke(frame);
        var allowed=new HashSet<string>(StringComparer.Ordinal){SessionProbe.SignalSession,SessionProbe.UserSession};
        TcpDirectProtocol.IncomingOpen opened;
        bool usedBrKey=false;int replyFlag=TcpDirectProtocol.P2pFlag|1;
        if(alternateBrKey.Length==32)
            opened=TcpDirectProtocol.ParseIncomingOpenDualKey(frame,key.Span,authSequence,localRole,alternateBrKey.Span,alternateBrAuthSequence,peerUuid,allowed,out usedBrKey,out replyFlag);
        else
            opened=TcpDirectProtocol.ParseIncomingOpen(frame,key.Span,authSequence,localRole,peerUuid,allowed);
        try
        {
            if(!admit(opened.SessionName))throw new InvalidOperationException("Application control has not admitted this session.");
            ConnectionFrame reply=alternateBrKey.Length==32
                ?TcpDirectProtocol.CreateOpenReplyWithFlag((usedBrKey?alternateBrKey:key).Span,usedBrKey?alternateBrAuthSequence:authSequence,frame.Sequence,replyFlag,ownUuid,pid,uid,opened.Mtu)
                :TcpDirectProtocol.CreateOpenReply(key.Span,authSequence,localRole,frame.Sequence,ownUuid,pid,uid,opened.Mtu);
            await P2pTcpAuthenticationServer.WriteAsync(stream,reply,handshake.Token);
            using var session=new DirectByteSession(stream,opened);await handler(session,token);
        }
        finally{CryptographicOperations.ZeroMemory(opened.ApplicationKey);}
    }
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;life.Cancel();listener.Stop();
        try{await accept;}catch(Exception e){Record(new{kind="BusinessAcceptLoopStopped",reason=e.GetType().Name});}
        await Task.WhenAll(active.Values);slots.Dispose();life.Dispose();
    }
}
