using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>Bounded legacy P2P endpoint negotiation and TCP-direct open, not a proxy channel or an IP tunnel.</summary>
public static class TcpDirectProtocol
{
    public const int ListenModule=16, SessionModule=6, P2pFlag=8, MaximumJsonBytes=8192, SupportedChannelCapabilities=0;
    public sealed record EndpointReply(IPAddress Address,int Port,int Uid);
    public sealed class PeerRejectedException(int code) : IOException("Peer rejected the TCP-direct request.")
    { public int Code { get; }=code; }
    public static void ValidateAddress(IPAddress ip)
    {
        byte[] b=ip.GetAddressBytes();
        if(ip.AddressFamily!=AddressFamily.InterNetwork || b[0] is 0 or 127 || b[0]>=224 || b.AsSpan().SequenceEqual(new byte[]{255,255,255,255}))
            throw new InvalidDataException("Expected a unicast P2P IPv4 address.");
    }
    private static void Port(int port){if(port is <1 or >65535)throw new InvalidDataException("Invalid TCP-direct port.");}
    public static byte[] CreateEndpointRequest(IPAddress local,int actualBoundPort,IPAddress peer,int uid)
    {
        ValidateAddress(local);ValidateAddress(peer);Port(actualBoundPort);
        if(local.Equals(peer)||uid<0)throw new ArgumentException("Invalid local P2P identity.");
        byte[] json=JsonSerializer.SerializeToUtf8Bytes(new{CODE=3,P2P_IP=local.ToString(),P2P_PORT=actualBoundPort,PEER_IP=peer.ToString(),PROTOCOL_TYPE=4,UID=uid,MIN_TP=false});
        byte[] nul=new byte[json.Length+1];json.CopyTo(nul,0);return nul;
    }
    public static EndpointReply ParseEndpointReply(ReadOnlySpan<byte> json,IPAddress expectedPeer)
    {
        ValidateAddress(expectedPeer);using var document=ParseJson(json);var r=document.RootElement;RejectPeer(r);
        if(r.GetProperty("CODE").GetInt32()!=3)throw new InvalidDataException("Unexpected endpoint reply code.");
        string text=r.GetProperty("P2P_IP").GetString()??"";
        if(!IPAddress.TryParse(text,out var ip)||text!=ip.ToString()||!ip.Equals(expectedPeer))throw new InvalidDataException("Endpoint differs from the authenticated P2P peer.");
        ValidateAddress(ip);int port=r.GetProperty("P2P_PORT").GetInt32();Port(port);
        int protocol=r.TryGetProperty("PROTOCOL_TYPE",out var p)?p.GetInt32():4;
        if(protocol!=4 || (r.TryGetProperty("MIN_TP",out var mt)&&mt.GetBoolean()))throw new NotSupportedException("Only ordinary IPv4 TCP-direct is supported.");
        return new(ip,port,r.TryGetProperty("UID",out var uid)?uid.GetInt32():-1);
    }
    public static EndpointReply ParseEndpointRequest(ReadOnlySpan<byte> json,IPAddress expectedPeer,IPAddress expectedLocal)
    {
        var endpoint=ParseEndpointReply(json,expectedPeer);using var document=ParseJson(json);
        if(document.RootElement.TryGetProperty("PEER_IP",out var destination) && destination.GetString()!=expectedLocal.ToString())
            throw new InvalidDataException("P2P endpoint request names another local address.");
        return endpoint;
    }
    public static byte[] CreateEndpointReply(IPAddress local,int actualBoundPort,int uid)
    {
        ValidateAddress(local);Port(actualBoundPort);if(uid<0)throw new ArgumentOutOfRangeException(nameof(uid));
        byte[] json=JsonSerializer.SerializeToUtf8Bytes(new{CODE=3,P2P_IP=local.ToString(),P2P_PORT=actualBoundPort,PROTOCOL_TYPE=4,UID=uid,MIN_TP=false});
        byte[] result=new byte[json.Length+1];json.CopyTo(result,0);return result;
    }
    public sealed record IncomingOpen(string SessionName,byte[] ApplicationKey,int Mtu,int PeerPid,int PeerUid)
    {public bool PeerRequestedUk{get;init;}public int OfferedCapabilities{get;init;}}
    public static IncomingOpen ParseIncomingOpen(ConnectionFrame frame,ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,string expectedPeerUuid,IReadOnlySet<string> allowedSessions)
    {
        if(frame.Module!=SessionModule||frame.Flag!=P2pFlag||!P2pAuthSequence.IsPeer(localRole,frame.Sequence))throw new InvalidDataException("Invalid peer TCP-direct opening role or header.");
        byte[] plain=SoftBusSessionCipher.Decrypt(key,authSequence,frame.Payload);
        try{return ParseIncomingOpenPayload(plain,expectedPeerUuid,allowedSessions);}
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
    internal static IncomingOpen ParseIncomingOpenDualKey(ConnectionFrame frame,ReadOnlySpan<byte> p2pKey,long p2pAuthSeq,P2pAuthRole localRole,
        ReadOnlySpan<byte> brKey,long brAuthSeq,string expectedPeerUuid,IReadOnlySet<string> allowedSessions,out bool usedBrKey,out int replyFlag)
    {
        if(frame.Module!=SessionModule||(frame.Flag!=P2pFlag&&frame.Flag!=2))throw new InvalidDataException("Invalid peer TCP-direct opening role or header.");
        byte[]? plain=null;usedBrKey=false;replyFlag=(frame.Flag&~1)|1;
        if(frame.Flag==P2pFlag)
        {
            if(!P2pAuthSequence.IsPeer(localRole,frame.Sequence))throw new InvalidDataException("Invalid peer TCP-direct opening role or header.");
            plain=SoftBusSessionCipher.Decrypt(p2pKey,p2pAuthSeq,frame.Payload);
        }
        else if(brKey.Length==32)
        {
            try{plain=SoftBusSessionCipher.Decrypt(brKey,brAuthSeq,frame.Payload);usedBrKey=true;}
            catch(Exception ex)when(ex is InvalidDataException or CryptographicException)
            {plain=SoftBusSessionCipher.Decrypt(p2pKey,p2pAuthSeq,frame.Payload);usedBrKey=false;}
        }
        else
        {
            throw new InvalidDataException("Invalid peer TCP-direct opening role or header.");
        }
        try{return ParseIncomingOpenPayload(plain,expectedPeerUuid,allowedSessions);}
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
    private static IncomingOpen ParseIncomingOpenPayload(ReadOnlySpan<byte> plain,string expectedPeerUuid,IReadOnlySet<string> allowedSessions)
    {
        using var document=ParseJson(plain);var r=document.RootElement;RejectPeer(r);
        if(r.GetProperty("CODE").GetInt32()!=1||r.GetProperty("DEVICE_ID").GetString()!=expectedPeerUuid||r.GetProperty("API_VERSION").GetInt32()!=2)
            throw new InvalidDataException("Incoming direct identity or profile mismatch.");
        string session=r.GetProperty("BUS_NAME").GetString()??"";
        if(!allowedSessions.Contains(session)||r.GetProperty("CLIENT_BUS_NAME").GetString()!=session)throw new InvalidDataException("Unexpected incoming direct application session.");
        bool ukHint=r.TryGetProperty("FORCE_GENERATE_UK",out var uk)&&uk.GetBoolean();
        int offered=r.TryGetProperty("TRANS_CAPABILITY",out var capability)?capability.GetInt32():0;
        if(offered<0)throw new InvalidDataException("Invalid incoming direct capability offer.");
        if(r.GetProperty("BUSINESS_TYPE").GetInt32()!=2||(r.TryGetProperty("FIRST_DATA_SIZE",out var fast)&&fast.GetInt32()!=0))
            throw new NotSupportedException("Only base byte sessions without fast data are implemented.");
        int mtu=r.TryGetProperty("MTU_SIZE",out var config)?config.GetInt32():0;
        if(mtu<0)throw new InvalidDataException("Invalid direct MTU offer.");mtu=mtu==0?65535:Math.Min(mtu,65535);
        int pid=r.GetProperty("PID").GetInt32(),uid=r.GetProperty("UID").GetInt32();if(pid<=0||uid<0)throw new InvalidDataException("Invalid incoming application process identity.");
        foreach(string name in new[]{"MY_HANDLE_ID","PEER_HANDLE_ID"})if(r.TryGetProperty(name,out var handle)&&handle.GetInt32()!=-1)throw new NotSupportedException("Direct application handles are not implemented.");
        byte[] appKey=Convert.FromBase64String(r.GetProperty("SESSION_KEY").GetString()??"");
        if(appKey.Length!=32){CryptographicOperations.ZeroMemory(appKey);throw new InvalidDataException("Invalid incoming direct application key.");}
        return new(session,appKey,mtu,pid,uid){PeerRequestedUk=ukHint,OfferedCapabilities=offered};
    }
    public static ConnectionFrame CreateOpenReply(ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,long peerSequence,string ownUuid,int pid,int uid,int negotiatedMtu)
    {
        if(!P2pAuthSequence.IsPeer(localRole,peerSequence))
            throw new ArgumentException("Invalid direct reply context.");
        return CreateOpenReplyWithFlag(key,authSequence,peerSequence,P2pFlag|1,ownUuid,pid,uid,negotiatedMtu);
    }
    internal static ConnectionFrame CreateOpenReplyWithFlag(ReadOnlySpan<byte> key,long authSequence,long peerSequence,int replyFlag,string ownUuid,int pid,int uid,int negotiatedMtu)
    {
        if(ownUuid.Length!=64||!ownUuid.All(char.IsAsciiHexDigit)||pid<=0||uid<0||negotiatedMtu is <1 or >65535)
            throw new ArgumentException("Invalid direct reply context.");
        byte[] json=JsonSerializer.SerializeToUtf8Bytes(new{CODE=1,API_VERSION=2,DEVICE_ID=ownUuid,UID=uid,PID=pid,TRANS_CAPABILITY=SupportedChannelCapabilities,MTU_SIZE=negotiatedMtu,
            FIRST_DATA_SIZE=0,PKG_NAME="org.hwcommshare.independent",AUTH_STATE="",MY_HANDLE_ID=-1,PEER_HANDLE_ID=-1});
        try{return new(SessionModule,peerSequence,replyFlag,SoftBusSessionCipher.Encrypt(key,authSequence,json));}
        finally{CryptographicOperations.ZeroMemory(json);}
    }
    public static ConnectionFrame CreateEndpointTransfer(ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,long outerSequence,long requestSequence,ReadOnlySpan<byte> json)
    {
        if(!P2pAuthSequence.IsOwn(localRole,outerSequence)||requestSequence<=0)throw new ArgumentOutOfRangeException(nameof(outerSequence));
        byte[] cipher=SoftBusSessionCipher.Encrypt(key,authSequence,json);
        try{return new(14,outerSequence,3,SoftBusFrames.EncodeAuthentication(new(0xFFFF0004,ListenModule,requestSequence,0,cipher)));}
        finally{CryptographicOperations.ZeroMemory(cipher);}
    }
    public static byte[] DecryptEndpointReply(ConnectionFrame frame,ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,long requestSequence)
    {
        if(frame.Module!=14||frame.Flag!=3||!P2pAuthSequence.IsPeer(localRole,frame.Sequence))throw new InvalidDataException("Invalid P2P transport role.");
        var inner=SoftBusFrames.DecodeAuthentication(frame.Payload);
        if(inner.DataType!=0xFFFF0004||inner.Module!=ListenModule||inner.Flag!=1||inner.Sequence!=requestSequence)throw new InvalidDataException("Unmatched P2P endpoint reply.");
        return SoftBusSessionCipher.Decrypt(key,authSequence,inner.Payload);
    }
    public static byte[] CreateOpenRequest(string ownUuid,string sourceSession,string targetSession,ReadOnlySpan<byte> appKey,int pid,int uid)
    {
        if(ownUuid.Length!=64||!ownUuid.All(char.IsAsciiHexDigit)||appKey.Length!=32||pid<=0||uid<0)throw new ArgumentException("Invalid independent TCP-direct identity.");
        if(new[]{sourceSession,targetSession}.Any(s=>string.IsNullOrWhiteSpace(s)||s.Length>255||s.Any(char.IsControl)))throw new ArgumentException("Invalid session name.");
        return JsonSerializer.SerializeToUtf8Bytes(new{CODE=1,API_VERSION=2,BUS_NAME=targetSession,GROUP_ID="",UID=uid,PID=pid,
            SESSION_KEY=Convert.ToBase64String(appKey),MTU_SIZE=65535,TRANS_CAPABILITY=SupportedChannelCapabilities,PKG_NAME="HwCommShare.Independent",CLIENT_BUS_NAME=sourceSession,
            AUTH_STATE="",ROUTE_TYPE=2,DEVICE_ID=ownUuid,BUSINESS_TYPE=2,FIRST_DATA_SIZE=0,AUTO_CLOSE_TIME=0,TRANS_FLAGS=2,
            MY_HANDLE_ID=-1,PEER_HANDLE_ID=-1,CALLING_TOKEN_ID=0,ACCOUNT_ID="",USER_ID=0,SOURCE_ACL_TOKEN_ID=0,SOURCE_ACL_EXTRA_INFO="",FORCE_GENERATE_UK=false});
    }
    public static ConnectionFrame CreateOpenFrame(ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,long requestSequence,ReadOnlySpan<byte> json)
    {
        // The low sequence bit must select this connection's real local AuthManager role.
        if(!P2pAuthSequence.IsOwn(localRole,requestSequence)||json.IsEmpty||json.Length>MaximumJsonBytes)throw new ArgumentException("Invalid TCP-direct open sequence or JSON.");
        return new(SessionModule,requestSequence,P2pFlag,SoftBusSessionCipher.Encrypt(key,authSequence,json));
    }
    public static int ValidateOpenReply(ConnectionFrame frame,ReadOnlySpan<byte> key,long authSequence,P2pAuthRole localRole,long requestSequence,string expectedPeerUuid)
    {
        if(!P2pAuthSequence.IsOwn(localRole,requestSequence)||frame.Module!=SessionModule||frame.Flag!=(P2pFlag|1)||frame.Sequence!=requestSequence)throw new InvalidDataException("Unmatched TCP-direct open reply.");
        byte[] plain=SoftBusSessionCipher.Decrypt(key,authSequence,frame.Payload);
        try
        {
            using var document=ParseJson(plain);var r=document.RootElement;RejectPeer(r);
            if(r.GetProperty("CODE").GetInt32()!=1||r.GetProperty("DEVICE_ID").GetString()!=expectedPeerUuid)throw new InvalidDataException("TCP-direct peer identity mismatch.");
            int mtu=r.GetProperty("MTU_SIZE").GetInt32();if(mtu<=0)throw new InvalidDataException("Invalid TCP-direct MTU.");
            if(r.TryGetProperty("FIRST_DATA_SIZE",out var fd)&&fd.GetInt32()!=0)throw new NotSupportedException("TCP-direct fast data not supported.");
            if(r.TryGetProperty("TRANS_CAPABILITY",out var cap)&&cap.GetInt32()!=0)throw new NotSupportedException("Unnegotiated TCP-direct capability.");
            return Math.Min(mtu,65535);
        }
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
    private static void RejectPeer(JsonElement r)
    {if(r.TryGetProperty("ERR_CODE",out var code)){int value=code.GetInt32();if(value!=0)throw new PeerRejectedException(value);throw new InvalidDataException("Error reply cannot imply successful negotiation.");}}
    private static JsonDocument ParseJson(ReadOnlySpan<byte> json)
    {
        if(json.IsEmpty||json.Length>MaximumJsonBytes)throw new InvalidDataException("Invalid TCP-direct JSON size.");
        if(json[^1]==0)json=json[..^1];
        var d=JsonDocument.Parse(json.ToArray(),new JsonDocumentOptions{MaxDepth=8});
        try{if(d.RootElement.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Expected TCP-direct object.");Unique(d.RootElement);return d;}catch{d.Dispose();throw;}
    }
    private static void Unique(JsonElement node)
    {
        if(node.ValueKind==JsonValueKind.Object){var keys=new HashSet<string>(StringComparer.Ordinal);foreach(var p in node.EnumerateObject()){if(!keys.Add(p.Name))throw new InvalidDataException("Duplicate TCP-direct field.");Unique(p.Value);}}
        else if(node.ValueKind==JsonValueKind.Array)foreach(var value in node.EnumerateArray())Unique(value);
    }
}
