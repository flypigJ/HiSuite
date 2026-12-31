using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace HwCommShare.Independent;

/// <summary>Owns one paired sharing lifetime; policy is shared across real BR and TCP application sessions.</summary>
public sealed record PairedSharingResult(bool InitialTcpDirectVerified,bool ControlInitializationObserved,int UserSessionsObserved,int TcpUserSessionsObserved,object? Control,
    IReadOnlyList<object> Events,IReadOnlyList<object> ProxyEvents,IReadOnlyList<object> P2pEvents,IReadOnlyList<object> BusinessEvents,IReadOnlyList<object> ModemEvents)
{
    public bool FullCommunicationSharingReady=>false;
    public string? FailureStage { get; init; }
    public int? PhoneResult { get; init; }
}

public sealed class PairedSharingSession
{
    private readonly AuthenticatedSessionContext br;private readonly BrSessionInbox inbox;private readonly TcpListener businessListener;private readonly int uid;
    private readonly bool requestNetwork;private readonly Func<UserApplicationInfo,ISharedNetworkControl,CancellationToken,Task> handleUser;
    private readonly Action<ReadOnlyMemory<byte>>? observeUser;
    private readonly ConcurrentQueue<object> events=new();private int started;
    public PairedSharingSession(AuthenticatedSessionContext br,BrSessionInbox inbox,TcpListener actualBusinessListener,int uid,bool requestNetwork,
        Func<UserApplicationInfo,ISharedNetworkControl,CancellationToken,Task> handleUser,Action<ReadOnlyMemory<byte>>? observeUser=null)
    {this.br=br;this.inbox=inbox;businessListener=actualBusinessListener;this.uid=uid;this.requestNetwork=requestNetwork;this.handleUser=handleUser;this.observeUser=observeUser;}
    public async Task<PairedSharingResult> RunAsync(P2pAuthenticatedContext p2p,OwnedP2pLinkLease lease,CancellationToken token)
    {
        if(Interlocked.Exchange(ref started,1)!=0)throw new InvalidOperationException("A paired sharing lifetime may run only once.");
        using var life=CancellationTokenSource.CreateLinkedTokenSource(token);
        SharedModemRuntime? modem=null;BrProxyApplicationService? proxy=null;P2pAuthenticatedChannel? control=null;TcpDirectBusinessService? incoming=null;TcpClient? initial=null;
        byte[] appKey=RandomNumberGenerator.GetBytes(32);Task? autoReader=null;bool opened=false;object? finalControl=null;
        var transportFailure=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? failureStage = null;
        int? phoneResult = null;
        Task<string?>? negotiation = null;
        try
        {
            var local=(IPEndPoint)businessListener.LocalEndpoint;
            if(p2p.PeerAddress.Equals(local.Address))throw new InvalidDataException("Invalid owned P2P address pair.");
            ReadOnlyMemory<byte> ownNode=br.OwnNodeInfo;if(ownNode.Span[^1]==0)ownNode=ownNode[..^1];using var node=System.Text.Json.JsonDocument.Parse(ownNode);
            string localNetworkId=node.RootElement.GetProperty("NETWORK_ID").GetString()??throw new InvalidDataException("Missing own LNN network ID.");
            modem=new(br.Own.DeviceId,br.PeerDeviceId,requestNetwork,handleUser,localNetworkId,observeUser);
            control=new(p2p,businessListener,uid,life.Token,lease);
            incoming=new(businessListener,p2p,br.Own.SoftBusUuid,br.PeerUuid,Environment.ProcessId,uid,modem.CanAdmit,(session,ct)=>modem.HandleSessionAsync(session,ct),life.Token,alternateBrKey:br.Key,alternateBrAuthSequence:br.AuthSequence);
            proxy=new(inbox,br,Environment.ProcessId,uid,modem.CanAdmit,modem.HandleSessionAsync,life.Token,alternateKey:p2p.Key,alternateAuthSequence:p2p.AuthSequence);
            var endpoint=await control.RequestEndpointAsync(life.Token);
            initial=new TcpClient(AddressFamily.InterNetwork);initial.Client.Bind(new IPEndPoint(local.Address,0));await initial.ConnectAsync(endpoint.Address,endpoint.Port,life.Token);initial.NoDelay=true;
            long sequence=P2pAuthSequence.New(p2p.LocalRole);
            byte[] json=TcpDirectProtocol.CreateOpenRequest(br.Own.SoftBusUuid,SessionProbe.AutoSession,SessionProbe.AutoSession,appKey,Environment.ProcessId,uid);
            try{await P2pTcpAuthenticationServer.WriteAsync(initial.GetStream(),TcpDirectProtocol.CreateOpenFrame(p2p.Key.Span,p2p.AuthSequence,p2p.LocalRole,sequence,json),life.Token);}
            finally{CryptographicOperations.ZeroMemory(json);}
            var response=await P2pTcpAuthenticationServer.ReadAsync(initial.GetStream(),life.Token);
            int mtu=TcpDirectProtocol.ValidateOpenReply(response,p2p.Key.Span,p2p.AuthSequence,p2p.LocalRole,sequence,br.PeerUuid);opened=true;inbox.ConfirmInitialTcpDirect();
            events.Enqueue(new{kind="InitialDirectApplicationVerified",mtu});
            async Task ObserveAuto()
            {
                try
                {
                    using var session=new DirectByteSession(initial.GetStream(),new(SessionProbe.AutoSession,appKey,mtu,Environment.ProcessId,uid));
                    while (!life.IsCancellationRequested)
                    {
                        byte[] bytes = await session.ReceiveAsync(life.Token);
                        try
                        {
                            modem.Handshake.Observe(bytes);
                            events.Enqueue(new { kind = "InitialApplicationBytes", bytes = bytes.Length });
                        }
                        finally { CryptographicOperations.ZeroMemory(bytes); }
                    }
                }
                catch (EndOfStreamException)
                {
                    events.Enqueue(new { kind = "InitialApplicationEofObserved" });
                    modem.Handshake.InitialClosed();
                }
                catch(OperationCanceledException)when(life.IsCancellationRequested){}
                catch(Exception e){transportFailure.TrySetException(e);}
            }
            autoReader=ObserveAuto();
            var cancellation=Task.Delay(Timeout.InfiniteTimeSpan,life.Token);
            var finished = Task.WhenAny(proxy.Completion, control.Completion, incoming.Completion,
                modem.Completion, transportFailure.Task, cancellation);
            negotiation = modem.Handshake.WaitAsync(life.Token);
            if (await Task.WhenAny(negotiation, finished) == negotiation)
            {
                failureStage = await negotiation;
            }
            if (failureStage is null)
            {
                var ended = await finished;
                if (ended != cancellation) await ended;
            }
        }
        catch(OperationCanceledException)when(token.IsCancellationRequested){}
        catch (TcpDirectProtocol.PeerRejectedException e) when (!opened)
        {
            failureStage = "direct-rejected";
            phoneResult = e.Code;
        }
        catch(Exception e){events.Enqueue(new{kind="SharingLifetimeStopped",reason=e.GetType().Name,errorMethod=e.TargetSite?.Name});}
        finally
        {
            if(modem is not null){await modem.DisposeAsync();finalControl=modem.ControlMetadata;}
            life.Cancel();inbox.EndInitialTcpDirect();
            if(autoReader is not null)await autoReader;
            if (negotiation is not null)
            {
                try { failureStage ??= await negotiation; }
                catch (OperationCanceledException) when (life.IsCancellationRequested) { }
                phoneResult = modem!.Handshake.Result;
            }
            if(control is not null)await control.DisposeAsync();
            if(incoming is not null)await incoming.DisposeAsync();
            if(proxy is not null)await proxy.DisposeAsync();
            initial?.Dispose();CryptographicOperations.ZeroMemory(appKey);
        }
        return new(opened,modem?.ControlInitializationObserved==true,modem?.UserSessionsObserved??0,modem?.TcpUserSessionsObserved??0,finalControl,
            events.ToArray(),proxy?.Events??[],control?.Events??[],incoming?.Events??[],modem?.Events??[])
            { FailureStage = failureStage, PhoneResult = phoneResult };
    }
}
