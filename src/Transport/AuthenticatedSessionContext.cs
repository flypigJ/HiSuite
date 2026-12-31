namespace HwCommShare.Independent;

/// <summary>Borrowed only within the authenticated continuation. Never persist or log keys, IDs or NodeInfo payload.</summary>
public sealed class AuthenticatedSessionContext
{
    internal AuthenticatedSessionContext(IBrSessionTransport transport, LocalIdentity own, string peerId,
        string peerUuid,string peerNetworkId,long authSequence,byte[] key,byte[] nodeInfo,BrControl control,DateTimeOffset? retryAt)
    {Transport=transport;Own=own;PeerDeviceId=peerId;PeerUuid=peerUuid;PeerNetworkId=peerNetworkId;AuthSequence=authSequence;Key=key;OwnNodeInfo=nodeInfo;Control=control;ReferenceRetryAt=retryAt;}
    public IBrSessionTransport Transport{get;}
    public LocalIdentity Own{get;}
    public string PeerDeviceId{get;}
    public string PeerUuid{get;}
    public string PeerNetworkId{get;}
    public long AuthSequence{get;}
    public ReadOnlyMemory<byte> Key{get;}
    public ReadOnlyMemory<byte> OwnNodeInfo{get;}
    public BrControl Control{get;}
    public DateTimeOffset? ReferenceRetryAt{get;}
}
