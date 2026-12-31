using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HonorHardware.WiseDevice;
using HwCommShare.Independent.Protocol;

namespace HwCommShare.Independent;

public sealed record P2pTcpAuthResult(bool IdentityMatched,bool PeerProofVerified,bool OwnProofSent,bool PeerNodeInfoVerified,
    bool PeerCloseAckReceived,bool LinkHandshakeReceived,string Outcome,IReadOnlyList<object> Events)
{
    public object? Continuation { get; init; }
    public bool ProofFailed { get; init; }
    public bool Authenticated=>IdentityMatched && PeerProofVerified && OwnProofSent && PeerNodeInfoVerified && PeerCloseAckReceived;
}

/// <summary>Borrowed authenticated state, invalidated when its continuation exits; never log or retain the key.</summary>
public sealed class P2pAuthenticatedContext : IDisposable
{
    private bool active=true;
    private readonly ReadOnlyMemory<byte> key;
    internal P2pAuthenticatedContext(Stream stream,ReadOnlyMemory<byte> key,long authSequence,P2pAuthRole localRole,long nextSequence,System.Net.IPAddress peerAddress,string? peerMac=null)
    {if(!P2pAuthSequence.IsOwn(localRole,nextSequence))throw new ArgumentException("Next sequence does not belong to the authenticated local role.");Stream=stream;this.key=key;AuthSequence=authSequence;LocalRole=localRole;NextOuterSequence=nextSequence;PeerAddress=peerAddress;PeerP2pMac=peerMac;}
    public Stream Stream { get; }
    public ReadOnlyMemory<byte> Key => active ? key : throw new ObjectDisposedException(nameof(P2pAuthenticatedContext));
    public long AuthSequence { get; }
    public P2pAuthRole LocalRole { get; }
    public long NextOuterSequence { get; }
    public System.Net.IPAddress PeerAddress { get; }
    internal string? PeerP2pMac { get; }
    public void Dispose()=>active=false;
}

/// <summary>Normal AUTH_LINK_TYPE_P2P: ConnPktHead(module14) + AuthDataHead, not ordinary Wi-Fi SocketPkt auth.</summary>
public static class P2pTcpAuthenticationServer
{
    public const int MaximumFrameBytes=65536;
    public static async Task<ConnectionFrame> ReadAsync(Stream stream,CancellationToken token)
    {
        byte[] header=new byte[24];await stream.ReadExactlyAsync(header,token);
        int length=SoftBusFrames.ReadConnectionLength(header);
        if(length<=0 || length>MaximumFrameBytes)throw new InvalidDataException("Invalid P2P TCP payload length.");
        byte[] packet=new byte[24+length];header.CopyTo(packet,0);await stream.ReadExactlyAsync(packet.AsMemory(24),token);
        return SoftBusFrames.DecodeConnection(packet);
    }
    public static async Task WriteAsync(Stream stream,ConnectionFrame frame,CancellationToken token)
    {
        if(frame.Payload.Length>MaximumFrameBytes)throw new InvalidDataException("P2P TCP payload exceeds limit.");
        byte[] bytes=SoftBusFrames.Encode(frame);try{await stream.WriteAsync(bytes,token);await stream.FlushAsync(token);}finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    public static async Task<P2pTcpAuthResult> RunAsync(Stream stream,LocalIdentity own,IndependentBinding binding,
        string expectedPeerUuid,ReadOnlyMemory<byte> ownNodeInfo,CancellationToken token,string? privateCaptureDirectory=null,
        Func<P2pAuthenticatedContext,CancellationToken,Task<object>>? continuation=null,
        AccountPakeV2Options? accountPakeOptions=null)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var events=new List<object>();bool matched=false,proof=false,ownProofSent=false,node=false,close=false,handshake=false;
        long authSeq=0,outerSeq=1;byte[] key=[];PeerNodeInfoClaims? claims=null;
        bool proofFailed = false;
        string outcome="AwaitingP2pIdentity";System.Net.IPAddress? peerAddress=null;string? peerMac=null;object? continued=null;
        using var crypto=new HiChainPskEcV1Server(binding.OwnEd25519Seed,binding.PeerPublicKey,Encoding.UTF8.GetBytes(own.DeviceId),binding.PeerAuthId,binding.GroupId);
        HiChainAccountPakeV2Server? accountPakeServer = null;
        if (accountPakeOptions is { Enabled: true } && WiseDeviceAuthAdapter.TryLoadMaterial(accountPakeOptions, own.DeviceId, out var material, out _) && material is not null)
        {
            accountPakeServer = HiChainAccountPakeV2Server.FromMaterial(material, accountPakeOptions.StaticSharedKeyMode);
        }
        async Task Send(uint type,int module,byte[] data,int flag=0,long? sequence=null)
        {
            try{await WriteAsync(stream,new(14,outerSeq,3,SoftBusFrames.EncodeAuthentication(new(type,module,sequence??authSeq,flag,data))),deadline.Token);outerSeq=checked(outerSeq+2);}
            finally{CryptographicOperations.ZeroMemory(data);}
        }
        try
        {
            for(int count=0;count<32;count++)
            {
                ConnectionFrame frame=await ReadAsync(stream,deadline.Token);
                if(privateCaptureDirectory is not null)
                {
                    Directory.CreateDirectory(privateCaptureDirectory);
                    string file=Path.Combine(privateCaptureDirectory,$"tcp-rx-{count:D2}-{Guid.NewGuid():N}-private.bin");
                    using var capture=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None);
                    capture.Write(SoftBusFrames.Encode(frame));
                }
                if(frame.Module!=14 || !P2pAuthSequence.IsOwn(P2pAuthRole.Client, frame.Sequence))throw new InvalidDataException("Unexpected P2P TCP connection module or side.");
                var inner=SoftBusFrames.DecodeAuthentication(frame.Payload);
                events.Add(new{kind="AuthFrameReceived",inner.Module,dataType=inner.DataType,inner.Flag,bytes=inner.Payload.Length});
                if(!matched)
                {
                    if(inner.DataType!=0xFFFF0003 || inner.Module!=1 || inner.Flag!=0 || !P2pAuthSequence.IsOwn(P2pAuthRole.Client, inner.Sequence))throw new InvalidDataException("Expected P2P client identity.");
                    using var doc=P2pAuthJson.Parse(inner.Payload);var root=doc.RootElement;
                    if(root.GetProperty("TECmd").GetString()!="retAuthInfo" ||
                        !string.Equals(root.GetProperty("TEDeviceId").GetString(),binding.PeerConnDeviceId,StringComparison.OrdinalIgnoreCase) ||
                        root.GetProperty("TEData").GetString()!=expectedPeerUuid)throw new CryptographicException("P2P identity is not the authenticated paired peer.");
                    claims = new PeerNodeInfoClaims(root);
                    events.Add(new { kind = "P2pPeerProfile", claims.AuthVersion, claims.RequestsLocalCertificate });
                    authSeq=inner.Sequence;matched=true;
                    byte[] identity=AuthConversation.CreateIdentityPayload(own.DeviceId,own.SoftBusUuid);
                    await Send(0xFFFF0003,1,identity,flag:1);outcome="P2pIdentityMatched";continue;
                }
                if(inner.DataType==0xFFFF0004 && inner.Module==15)
                {
                    if(!proof || !ownProofSent || !node || !close)throw new InvalidDataException("P2P link handshake arrived before complete authentication.");
                    byte[] plain=SoftBusSessionCipher.Decrypt(key,authSeq,inner.Payload);
                    try{using var j=P2pAuthJson.Parse(plain);var p=j.RootElement;if(p.GetProperty("KEY_COMMAND_TYPE").GetInt32()!=13)throw new NotSupportedException("Unsupported P2P TCP control command.");
                        string mac=p.GetProperty("KEY_MAC").GetString()??"";string ip=p.GetProperty("KEY_IP").GetString()??"";
                        if(mac.Length!=17 || !mac.Split(':').All(part=>part.Length==2 && part.All(char.IsAsciiHexDigit)) || !System.Net.IPAddress.TryParse(ip,out var address) || address.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork)throw new InvalidDataException("Invalid authenticated P2P link fields.");
                        peerAddress=address;peerMac=mac.ToLowerInvariant();handshake=true;outcome="P2pTcpAuthenticationAndLinkHandshakeVerified";events.Add(new{kind="AuthenticatedLinkHandshake",command=13});break;
                    }finally{CryptographicOperations.ZeroMemory(plain);}
                }
                if(inner.Sequence!=authSeq || inner.Flag!=0)throw new InvalidDataException("P2P authentication sequence or format changed.");
                if(inner.DataType==0xFFFF0001 && inner.Module==3)
                {
                    using var j=P2pAuthJson.Parse(inner.Payload);
                    if (accountPakeServer is not null &&
                        j.RootElement.TryGetProperty("authForm", out var afProp) && afProp.TryGetInt32(out int af) && af == 1 &&
                        j.RootElement.TryGetProperty("step", out var stProp) && stProp.TryGetInt32(out int st) &&
                        st is HiChainAccountPakeV2Server.StepClientOne or HiChainAccountPakeV2Server.StepClientTwo)
                    {
                        events.Add(new { kind = "AccountPakeV2ServerMessage", step = st });
                        if (st == HiChainAccountPakeV2Server.StepClientOne)
                        {
                            var reply = accountPakeServer.ProcessClientStepOne(j.RootElement);
                            await Send(0xFFFF0001, 3, WiseDeviceAuthAdapter.EncodeTransmitMessage(reply, isDeviceLevel: false));
                            outcome = "P2pAccountPakeChallengeSent";
                        }
                        else
                        {
                            var res = accountPakeServer.ProcessClientStepTwo(j.RootElement, out var confirmJson);
                            key = res.SessionKey; proof = true;
                            await Send(0xFFFF0001, 3, WiseDeviceAuthAdapter.EncodeTransmitMessage(confirmJson, isDeviceLevel: false));
                            ownProofSent = true;
                            await Send(0xFFFF0002, 5, SoftBusSessionCipher.Encrypt(key, authSeq, ownNodeInfo.Span));
                            outcome = "P2pAccountPakePeerProofVerified";
                        }
                        continue;
                    }
                    if (crypto.DeclineUnsupportedGroup(j.RootElement) is { } decline)
                    {
                        await Send(0xFFFF0001, 3, decline);
                        events.Add(new { kind = "UnsupportedGroupDeclined", authForm = j.RootElement.GetProperty("authForm").GetInt32(),
                            pairedAlternativeMatched = j.RootElement.GetProperty("alternative").GetString() == binding.GroupId });
                        continue;
                    }
                    int message=j.RootElement.GetProperty("message").GetInt32();events.Add(new{kind="HiChainMessage",message});
                    if(message==0x11){await Send(0xFFFF0001,3,crypto.ProcessClientRequest(j.RootElement));outcome="P2pServerChallengeSent";}
                    else if(message==0x12)
                    {
                        var reply=crypto.ProcessClientConfirm(j.RootElement);key=reply.SessionKey;proof=true;
                        await Send(0xFFFF0001,3,reply.Confirm);ownProofSent=true;
                        await Send(0xFFFF0002,5,SoftBusSessionCipher.Encrypt(key,authSeq,ownNodeInfo.Span));outcome="P2pPeerProofVerified";
                    }
                    else throw new InvalidDataException("Unexpected HiChain server message.");
                }
                else if(inner.DataType==0xFFFF0002 && inner.Module==5)
                {
                    if(claims is null || !proof || node)throw new InvalidDataException("P2P NodeInfo out of order.");
                    byte[] plain=SoftBusSessionCipher.Decrypt(key,authSeq,inner.Payload);
                    try{claims.Validate(plain,binding.PeerConnDeviceId);node=true;}
                    finally{CryptographicOperations.ZeroMemory(plain);}
                    await Send(0xFFFF0005,0,[0]);outcome="P2pNodeInfoVerified";
                }
                else if(inner.DataType==0xFFFF0005 && inner.Module==0 && inner.Payload.AsSpan().SequenceEqual(new byte[]{0}))
                {
                    if (!proof || !ownProofSent || close) throw new InvalidDataException("Unexpected P2P NodeInfo acknowledgement.");
                    close = true;
                }
                else throw new NotSupportedException("Unsupported P2P authentication message.");
            }
            if(matched && proof && ownProofSent && node && close && handshake && continuation is not null)
            {
                using var borrowed=new P2pAuthenticatedContext(stream,key,authSeq,P2pAuthRole.Server,outerSeq,peerAddress!,peerMac);
                continued=await continuation(borrowed,token);
            }
        }
        catch(Exception e)when(e is IOException or InvalidDataException or CryptographicException or JsonException or InvalidOperationException or NotSupportedException or ArgumentException or KeyNotFoundException or OperationCanceledException or OverflowException)
        {
            proofFailed = matched && !proof && e is CryptographicException;
            outcome = e is HiChainPskEcV1Server.PairedGroupUnavailableException ? "P2pGroupUnavailable" :
                handshake ? "P2pAuthenticatedContinuationIncomplete" : "P2pTcpAuthenticationIncomplete";
            events.Add(new{kind="Failure",errorType=e.GetType().Name,errorMethod=e.TargetSite?.Name,hresult=e.HResult});
        }
        finally{accountPakeServer?.Dispose();CryptographicOperations.ZeroMemory(key);}
        return new(matched,proof,ownProofSent,node,close,handshake,outcome,events){Continuation=continued, ProofFailed=proofFailed};
    }
}
