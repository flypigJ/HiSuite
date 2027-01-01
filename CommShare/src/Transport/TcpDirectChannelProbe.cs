using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

public sealed record TcpDirectProbeResult(bool EndpointVerified,bool TcpConnected,bool SessionOpenVerified,int? NegotiatedMtu,int? PeerErrorCode,string Stage,IReadOnlyList<object> Events)
{ public string SessionName { get; init; }="com.huawei.boosterd.autohandshake";
    public int VerifiedBusinessPackets { get; init; }
    public SessionProbeResult? ControlSession { get; init; }
    public bool ControlRanBeforeOwnedSocketDisposal { get; init; }
    public bool FullCommunicationSharingReady=>false; }

/// <summary>Explicit bounded interoperability diagnostic. No routes, DNS, ICS or persistent data service.</summary>
public static class TcpDirectChannelProbe
{
    public static async Task<object> RunAsync(P2pAuthenticatedContext auth,IPAddress local,IPAddress actualSocketPeer,string ownUuid,string peerUuid,int pid,int uid,CancellationToken token,string? privateCaptureDirectory=null,
        BrSessionInbox? controlInbox=null,Func<CancellationToken,Task<SessionProbeResult>>? controlContinuation=null)
    {
        if((controlInbox is null)!=(controlContinuation is null))throw new ArgumentException("A control continuation and its routed inbox must be supplied together.");
        SessionProbeResult? controlResult=null;bool controlHeld=false;
        var events=new List<object>();bool endpoint=false,connected=false,opened=false;int? mtu=null,error=null;int businessPackets=0;string stage="ValidateAuthenticatedEndpoint";
        using var life=CancellationTokenSource.CreateLinkedTokenSource(token);life.CancelAfter(TimeSpan.FromSeconds(controlInbox is null?15:40));
        P2pAuthenticatedChannel? postAuthControl=null;TcpDirectBusinessService? postAuthBusiness=null;
        TcpListener? advertised=null;byte[] appKey=RandomNumberGenerator.GetBytes(32);int capture=0;
        async Task Write(Stream stream,ConnectionFrame frame)
        {
            Capture(frame,"tx");await P2pTcpAuthenticationServer.WriteAsync(stream,frame,life.Token);
        }
        void Capture(ConnectionFrame frame,string direction)
        {
            if(privateCaptureDirectory is null)return;
            Directory.CreateDirectory(privateCaptureDirectory);
            string path=Path.Combine(privateCaptureDirectory,$"tdc-{capture++:D2}-{direction}-{Guid.NewGuid():N}-private.bin");
            byte[] bytes=SoftBusFrames.Encode(frame);try{using var file=new FileStream(path,FileMode.CreateNew);file.Write(bytes);}finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        try
        {
            if(!auth.PeerAddress.Equals(actualSocketPeer))throw new InvalidDataException("Authenticated peer IP differs from the established P2P socket.");
            TcpDirectProtocol.ValidateAddress(local);advertised=new TcpListener(local,0);advertised.Start(1);
            int port=((IPEndPoint)advertised.LocalEndpoint).Port;
            events.Add(new{kind="ActualDirectListenerBound",port,addressBoundToAuthenticatedLink=true,localAuthRole=auth.LocalRole.ToString()});
            await using var control=postAuthControl=new P2pAuthenticatedChannel(auth,advertised,uid,life.Token);
            await using var business=postAuthBusiness=new TcpDirectBusinessService(advertised,auth,ownUuid,peerUuid,pid,uid,
                _=>false,(_,_)=>throw new InvalidOperationException("This initial-control diagnostic does not admit later user sessions."),life.Token);
            stage="AwaitEndpointReply";
            TcpDirectProtocol.EndpointReply target=await control.RequestEndpointAsync(life.Token);
            byte[] request;
            ConnectionFrame response;
            endpoint=true;events.Add(new{kind="AuthenticatedDirectEndpointVerified",module=16,protocol=4});
            stage="ConnectDirectBusinessSocket";
            using var direct=new TcpClient(AddressFamily.InterNetwork);direct.Client.Bind(new IPEndPoint(local,0));
            await direct.ConnectAsync(target.Address,target.Port,life.Token);direct.NoDelay=true;connected=true;
            events.Add(new{kind="IndependentDirectTcpConnected",boundToAuthenticatedLink=true});
            long directSequence=P2pAuthSequence.New(auth.LocalRole);
            request=TcpDirectProtocol.CreateOpenRequest(ownUuid,"com.huawei.boosterd.autohandshake","com.huawei.boosterd.autohandshake",appKey,pid,uid);
            try{await Write(direct.GetStream(),TcpDirectProtocol.CreateOpenFrame(auth.Key.Span,auth.AuthSequence,auth.LocalRole,directSequence,request));}
            finally{CryptographicOperations.ZeroMemory(request);}
            stage="AwaitDirectSessionOpen";
            response=await P2pTcpAuthenticationServer.ReadAsync(direct.GetStream(),life.Token);Capture(response,"rx");
            mtu=TcpDirectProtocol.ValidateOpenReply(response,auth.Key.Span,auth.AuthSequence,auth.LocalRole,directSequence,peerUuid);
            opened=true;stage="DirectSessionOpenVerified";events.Add(new{kind="EncryptedDirectSessionOpenVerified",module=6,negotiatedMtu=mtu});
            if(controlInbox is not null)
            {
                controlInbox.ConfirmInitialTcpDirect();stage="ProcessRoutedSignalControl";
                var processing=controlContinuation!(life.Token);
                if(await Task.WhenAny(processing,control.Completion,business.Completion)!=processing)
                {
                    life.Cancel();try{await processing;}catch(OperationCanceledException){}
                    await control.Completion;await business.Completion;
                    throw new IOException("P2P service ended before the application control callback.");
                }
                controlResult=await processing;controlHeld=true;
                events.Add(new{kind="RoutedControlCompletedBeforeOwnedSocketDisposal",controlResult.Success,controlResult.SignalChannelEstablished,controlResult.RilHandshakeConfirmed});
                stage="DirectSessionAndRoutedControlObserved";
            }
            // The native DModem admits an initial autohandshake, not an unannounced user session.
            // Observe one normal application packet; do not manufacture capability, RIL or IP traffic.
            using var observation=CancellationTokenSource.CreateLinkedTokenSource(life.Token);observation.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                var data=await TcpDirectDataCodec.ReadAsync(direct.GetStream(),appKey,observation.Token);
                try
                {
                    if(data.Flag==1)throw new InvalidDataException("Unsolicited TCP data acknowledgement.");
                    businessPackets++;events.Add(new{kind="AuthenticatedDirectBusinessPacket",data.Sequence,data.Flag,bytes=data.Payload.Length,
                        expectedSessionAnnouncement=data.Payload.AsSpan().SequenceEqual(System.Text.Encoding.UTF8.GetBytes("com.huawei.boosterd.autohandshake"))});
                    if(data.Flag==2)
                    {
                        byte[] ack=new byte[4];System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(ack,data.Sequence);
                        byte[] packet=TcpDirectDataCodec.Encode(appKey,data.Sequence,1,ack);try{await direct.GetStream().WriteAsync(packet,life.Token);}finally{CryptographicOperations.ZeroMemory(packet);}
                        events.Add(new{kind="DirectTransportAckSent"});
                    }
                }finally{CryptographicOperations.ZeroMemory(data.Payload);}
            }
            catch(OperationCanceledException)when(!life.IsCancellationRequested){events.Add(new{kind="BoundedBusinessObservationEnded"});}
            catch(EndOfStreamException)when(controlResult?.Success==true){events.Add(new{kind="InitialDirectEofObservedAfterControl"});}
            // EOF closes this diagnostic socket. No synthetic application/network packets are sent.
        }
        catch(Exception e)when(e is IOException or SocketException or InvalidDataException or JsonException or CryptographicException or ArgumentException or InvalidOperationException or NotSupportedException or KeyNotFoundException or OperationCanceledException or OverflowException)
        {
            if(e is TcpDirectProtocol.PeerRejectedException peer)error=peer.Code;
            events.Add(new{kind="DirectProbeStopped",stage,errorType=e.GetType().Name,errorMethod=e.TargetSite?.Name,peerErrorCode=error,hresult=e.HResult});
        }
        finally{events.Add(new{kind="PostAuthP2pServiceObserved",controlEvents=postAuthControl?.Events,businessEvents=postAuthBusiness?.Events});controlInbox?.EndInitialTcpDirect();advertised?.Stop();CryptographicOperations.ZeroMemory(appKey);}
        return new TcpDirectProbeResult(endpoint,connected,opened,mtu,error,stage,events){VerifiedBusinessPackets=businessPackets,ControlSession=controlResult,ControlRanBeforeOwnedSocketDisposal=controlHeld};
    }
}
