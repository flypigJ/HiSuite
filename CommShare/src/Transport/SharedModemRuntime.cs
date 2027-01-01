using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Threading.Channels;

namespace HwCommShare.Independent;

public sealed record UserApplicationInfo(string SessionName,int Mtu,ApplicationTransport Transport);
/// <summary>One control actor for authenticated signal and user messages; kernel IP traffic is not put in these messages.</summary>
public sealed class SharedModemRuntime : IAsyncDisposable, ISharedNetworkControl
{
    private abstract record LocalCommand;
    private sealed record RouteRequest(AssignedSharingSource Source,TaskCompletionSource<PeerRouteConfiguration.Reply> Done):LocalCommand;
    private sealed record UserControl(IApplicationByteSession Session,byte[] Payload,TaskCompletionSource Done):LocalCommand;
    private readonly Channel<LocalCommand> commands=Channel.CreateBounded<LocalCommand>(new BoundedChannelOptions(16){SingleReader=true,SingleWriter=false});
    private RouteRequest? routeRequest;private readonly ModemControlState state;
    private readonly Func<UserApplicationInfo,ISharedNetworkControl,CancellationToken,Task> userHandler;private readonly Action<ReadOnlyMemory<byte>>? observeUser;
    private readonly object ownership=new();private readonly Dictionary<long,Task> running=new();private readonly CancellationTokenSource stop=new();
    private readonly TaskCompletionSource completed=new(TaskCreationOptions.RunContinuationsAsynchronously);private readonly ConcurrentQueue<object> events=new();
    private readonly TaskCompletionSource<DataCallSetup.Response> configurationReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal MobileHandshake Handshake { get; } = new();
    private bool stopping,userActive;private long nextId;private int initialized,proofObserved,userObserved,tcpUserObserved,userMessages;
    public SharedModemRuntime(string ownDeviceId,string peerDeviceId,bool requestNetwork,Func<UserApplicationInfo,ISharedNetworkControl,CancellationToken,Task> userHandler,string? localNetworkId=null,Action<ReadOnlyMemory<byte>>? observeUser=null)
    {state=new(ownDeviceId,peerDeviceId,requestNetwork,localNetworkId);this.userHandler=userHandler;this.observeUser=observeUser;}
    public Task Completion=>completed.Task;public bool IsControlInitialized=>Volatile.Read(ref initialized)==1;
    public bool ControlInitializationObserved=>Volatile.Read(ref proofObserved)==1;
    public int UserSessionsObserved=>Volatile.Read(ref userObserved);public int TcpUserSessionsObserved=>Volatile.Read(ref tcpUserObserved);
    public int UserControlMessagesReceived=>Volatile.Read(ref userMessages);
    [JsonIgnore]public DataCallSetup.Response? Configuration=>state.Configuration;
    public Task<DataCallSetup.Response> WaitForConfigurationAsync(CancellationToken token) =>
        state.Configuration is { } existing ? Task.FromResult(existing) : configurationReady.Task.WaitAsync(token);
    public object ControlMetadata=>state.Metadata();public IReadOnlyList<object> Events=>events.ToArray();
    public bool CanAdmit(string name){lock(ownership)return !stopping&&(name==SessionProbe.SignalSession?Handshake.Pending:name==SessionProbe.UserSession&&!userActive&&state.CanAdmitUser);}
    public async Task<PeerRouteConfiguration.Reply> ConfigurePeerRouteAsync(AssignedSharingSource source,CancellationToken token)
    {
        var request=new RouteRequest(source,new(TaskCreationOptions.RunContinuationsAsynchronously));
        lock(ownership){if(stopping||!userActive||!state.CanAdmitUser||routeRequest is not null)throw new InvalidOperationException("No owned active user route operation is available.");routeRequest=request;}
        if(!commands.Writer.TryWrite(request))throw new IOException("Local network command queue is unavailable.");
        return await request.Done.Task.WaitAsync(token);
    }
    private void Record(object entry){events.Enqueue(entry);while(events.Count>128)events.TryDequeue(out _);}
    private async Task SendEffects(IApplicationByteSession session,IEnumerable<PreparedModemSend> initial,CancellationToken token)
    {
        var sends=new Queue<PreparedModemSend>(initial);
        try{while(sends.TryDequeue(out var send)){using(send){await session.SendAsync(send.Payload,token);foreach(var next in state.MarkWritten(send))sends.Enqueue(next);Record(new{kind="ModemEffectWritten",purpose=send.Purpose.ToString(),bytes=send.Payload.Length});}}}
        finally{while(sends.TryDequeue(out var remaining))remaining.Dispose();}
    }
    private async Task HandleControl(IApplicationByteSession session,ReadOnlyMemory<byte> message,CancellationToken token)
    {
        await SendEffects(session,state.HandleControl(message.Span),token);
        if(state.Configuration is {} cfg) configurationReady.TrySetResult(cfg);
        if(state.PeerRouteReply is {} reply)routeRequest?.Done.TrySetResult(reply);
        if(state.RilHandshakeConfirmed&&state.RilSupportWritten){Volatile.Write(ref initialized,1);Volatile.Write(ref proofObserved,1);}
        Record(new{kind="ModemStateObserved",origin=session.SessionName,state=state.Metadata()});
    }
    private async Task ReadUserControls(IApplicationByteSession session,CancellationToken token)
    {
        while(!token.IsCancellationRequested)
        {
            byte[] message=await session.ReceiveAsync(token);bool transferred=false;
            try
            {
                observeUser?.Invoke(message);Interlocked.Increment(ref userMessages);
                var command=new UserControl(session,message,new(TaskCreationOptions.RunContinuationsAsynchronously));
                await commands.Writer.WriteAsync(command,token);transferred=true;await command.Done.Task.WaitAsync(token);
            }
            finally{if(!transferred)CryptographicOperations.ZeroMemory(message);}
        }
    }
    public async Task HandleSessionAsync(IApplicationByteSession session,CancellationToken token)
    {
        bool signal=session.SessionName==SessionProbe.SignalSession;long id;var done=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (ownership)
        {
            if (!CanAdmit(session.SessionName) || (signal && !Handshake.AdmitSignal()))
                throw new InvalidOperationException("Session was not admitted by the current modem state.");
            if (!signal) userActive = true;
            id = ++nextId;
            running.Add(id, done.Task);
        }
        using var life=CancellationTokenSource.CreateLinkedTokenSource(token,stop.Token);
        Task<byte[]>? incoming=null;Task<bool>? localReady=null;Task? userRead=null,userOperation=null;
        try
        {
            Record(new{kind="ModemApplicationSessionStarted",session.SessionName,session.Mtu,transport=session.Transport.ToString()});
            if(!signal)
            {
                Interlocked.Increment(ref userObserved);if(session.Transport==ApplicationTransport.TcpDirect)Interlocked.Increment(ref tcpUserObserved);
                userRead=ReadUserControls(session,life.Token);userOperation=userHandler(new(session.SessionName,session.Mtu,session.Transport),this,life.Token);
                await await Task.WhenAny(userRead,userOperation);return;
            }
            while(!life.IsCancellationRequested)
            {
                incoming??=session.ReceiveAsync(life.Token);localReady??=commands.Reader.WaitToReadAsync(life.Token).AsTask();
                if(await Task.WhenAny(incoming,localReady)==localReady)
                {
                    bool ready=await localReady;localReady=null;if(!ready)break;
                    while(commands.Reader.TryRead(out var command))
                    {
                        if(command is RouteRequest route)
                        {try{await SendEffects(session,new[]{state.PreparePeerRoute(route.Source)},life.Token);}catch(Exception e){route.Done.TrySetException(e);throw;}}
                        else if(command is UserControl user)
                        {try{await HandleControl(user.Session,user.Payload,life.Token);user.Done.TrySetResult();}catch(Exception e){user.Done.TrySetException(e);throw;}finally{CryptographicOperations.ZeroMemory(user.Payload);}}
                    }
                    continue;
                }
                byte[] message=await incoming;incoming=null;try{await HandleControl(session,message,life.Token);}finally{CryptographicOperations.ZeroMemory(message);}
            }
        }
        catch(OperationCanceledException)when(life.IsCancellationRequested){}
        catch(Exception e){completed.TrySetException(e);Record(new{kind="ModemSessionFailed",reason=e.GetType().Name,method=e.TargetSite?.Name,protocolReason=e.TargetSite?.DeclaringType==typeof(PeerRouteConfiguration)?e.Message:null,routeDecision=e.Data["RouteDecision"],unboundSocketSourceMatches=e.Data["UnboundSocketSourceMatches"],socketNativeError=e.Data["SocketNativeError"],socketSourceMatchesAfterFailure=e.Data["SocketSourceMatchesAfterFailure"]});throw;}
        finally
        {
            life.Cancel();
            if(signal)
            {
                Volatile.Write(ref initialized,0);
                if(incoming is not null){try{byte[] remaining=await incoming;CryptographicOperations.ZeroMemory(remaining);}catch{}}
                if(localReady is not null){try{await localReady;}catch{}}
                var ended=new IOException("Signal ended before local control completion.");routeRequest?.Done.TrySetException(ended);
                while(commands.Reader.TryRead(out var queued)){if(queued is UserControl user){CryptographicOperations.ZeroMemory(user.Payload);user.Done.TrySetException(ended);}else if(queued is RouteRequest route)route.Done.TrySetException(ended);}
                try{using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(2));var send=state.PrepareCleanup();if(send is not null)await SendEffects(session,new[]{send},cleanup.Token);}catch(Exception e){Record(new{kind="ModemCleanupFailed",reason=e.GetType().Name});}
                completed.TrySetResult();
            }
            else{foreach(var task in new[]{userRead,userOperation})if(task is not null){try{await task;}catch{}}}
            lock(ownership){if(!signal)userActive=false;running.Remove(id);}done.TrySetResult();
        }
    }
    public async ValueTask DisposeAsync()
    {
        Task[] handlers;lock(ownership){if(stopping)return;stopping=true;handlers=running.Values.ToArray();}
        Volatile.Write(ref initialized,0);stop.Cancel();commands.Writer.TryComplete();await Task.WhenAll(handlers);state.Dispose();stop.Dispose();completed.TrySetResult();
    }
}
