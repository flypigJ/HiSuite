using System.Net;

namespace CleanShare.Nearby;

/// <summary>
/// Deterministic states of the Nearby BLE 0xFE35 proximity and P2P bootstrap state machine.
/// </summary>
public enum ProximityState
{
    Idle = 0,
    Enabled = 1,
    Discovered = 2,
    P2pNegotiating = 3,
    Connected = 4,
}

/// <summary>
/// Negotiated loopback link endpoint information established when entering <see cref="ProximityState.Connected"/>.
/// </summary>
public sealed record NegotiatedP2pLink(
    string EndpointHost,
    int ControlPort,
    int DataPort,
    int LinkRole,
    byte[] SessionTokenShort);

/// <summary>
/// Enforces the proximity discovery and P2P link bootstrap lifecycle:
/// <c>Idle -&gt; Enabled -&gt; Discovered -&gt; P2pNegotiating -&gt; Connected</c>.
/// </summary>
public sealed class ProximityStateMachine
{
    public ProximityState State { get; private set; } = ProximityState.Idle;
    public BleSegmentA? LocalSegmentA { get; private set; }
    public BleSegmentA? PeerSegmentA { get; private set; }
    public BleSegmentB? PeerSegmentB { get; private set; }
    public NegotiatedP2pLink? NegotiatedLink { get; private set; }

    public void Enable(BleSegmentA localAdvertisement)
    {
        ArgumentNullException.ThrowIfNull(localAdvertisement);
        EnsureState(ProximityState.Idle, nameof(Enable));
        LocalSegmentA = localAdvertisement;
        State = ProximityState.Enabled;
    }

    public void OnPeerDiscovered(BleSegmentA peerSegmentA, BleSegmentB? peerSegmentB = null)
    {
        ArgumentNullException.ThrowIfNull(peerSegmentA);
        EnsureState(ProximityState.Enabled, nameof(OnPeerDiscovered));
        PeerSegmentA = peerSegmentA;
        PeerSegmentB = peerSegmentB;
        State = ProximityState.Discovered;
    }

    public byte[] BeginP2pNegotiation(NearbySessionContext session, IEnumerable<TlvNode> negotiationTlvs)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(negotiationTlvs);
        EnsureState(ProximityState.Discovered, nameof(BeginP2pNegotiation));

        byte[] encryptedPayload = session.ProtectTlvNodes(negotiationTlvs);
        State = ProximityState.P2pNegotiating;
        return encryptedPayload;
    }

    public NegotiatedP2pLink CompleteConnectionFromTlv(NearbySessionContext session, ReadOnlySpan<byte> protectedBootstrapTlv)
    {
        ArgumentNullException.ThrowIfNull(session);
        EnsureState(ProximityState.P2pNegotiating, nameof(CompleteConnectionFromTlv));

        IReadOnlyList<TlvNode> tlvs = session.UnprotectTlvNodes(protectedBootstrapTlv, autoRotateSessionMaterial: true);

        string host = TlvCodec.FindTagRecursive(tlvs, NearbyTlvTag.LinkEndpointHost)?.AsUtf8()
            ?? throw new InvalidDataException("Missing LinkEndpointHost (0x0F04) in P2P bootstrap TLV.");
        int controlPort = TlvCodec.FindTagRecursive(tlvs, NearbyTlvTag.ControlPort)?.AsInt32()
            ?? throw new InvalidDataException("Missing ControlPort (0x0306) in P2P bootstrap TLV.");
        int dataPort = TlvCodec.FindTagRecursive(tlvs, NearbyTlvTag.DataPort)?.AsInt32()
            ?? throw new InvalidDataException("Missing DataPort (0x0307) in P2P bootstrap TLV.");
        int linkRole = TlvCodec.FindTagRecursive(tlvs, NearbyTlvTag.LinkRole)?.AsInt32() ?? 2;
        byte[] sessionToken = TlvCodec.FindTagRecursive(tlvs, NearbyTlvTag.SessionTokenShort)?.AsBytes() ?? new byte[8];

        return CompleteConnection(host, controlPort, dataPort, linkRole, sessionToken);
    }

    public NegotiatedP2pLink CompleteConnection(
        string endpointHost,
        int controlPort,
        int dataPort,
        int linkRole = 1,
        byte[]? sessionTokenShort = null)
    {
        EnsureState(ProximityState.P2pNegotiating, nameof(CompleteConnection));
        if (!IPAddress.TryParse(endpointHost, out IPAddress? addr) || !IPAddress.IsLoopback(addr))
        {
            throw new InvalidOperationException($"Only loopback endpoint addresses are permitted, got '{endpointHost}'.");
        }

        if (controlPort is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(controlPort), "ControlPort must be in 1..65535.");
        }

        if (dataPort is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(dataPort), "DataPort must be in 1..65535.");
        }

        byte[] token = sessionTokenShort ?? new byte[8];
        if (token.Length != 8)
        {
            throw new ArgumentException("SessionTokenShort must be 8 bytes.", nameof(sessionTokenShort));
        }

        NegotiatedLink = new NegotiatedP2pLink(endpointHost, controlPort, dataPort, linkRole, token.ToArray());
        State = ProximityState.Connected;
        return NegotiatedLink;
    }

    public void Reset()
    {
        State = ProximityState.Idle;
        LocalSegmentA = null;
        PeerSegmentA = null;
        PeerSegmentB = null;
        NegotiatedLink = null;
    }

    private void EnsureState(ProximityState expected, string operation)
    {
        if (State != expected)
        {
            throw new InvalidOperationException(
                $"Cannot execute '{operation}' while in state '{State}'; expected '{expected}'.");
        }
    }
}
