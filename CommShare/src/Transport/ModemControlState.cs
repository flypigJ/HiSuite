using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace HwCommShare.Independent;

public enum ModemSendPurpose{Capability,RilSupport,RilHandshake,ActivateNetwork,SetupDataCall,DeactivateNetwork,ConfigurePeerRoute}
public sealed class PreparedModemSend : IDisposable
{
    private readonly byte[] payload;
    internal PreparedModemSend(long id,ModemSendPurpose purpose,byte[] payload){Id=id;Purpose=purpose;this.payload=payload;}
    public long Id{get;}public ModemSendPurpose Purpose{get;}
    [JsonIgnore] public ReadOnlyMemory<byte> Payload=>payload;
    public void Dispose()=>CryptographicOperations.ZeroMemory(payload);
}

/// <summary>Transport-independent normal modem protocol. Prepared bytes are not counted as written or peer-confirmed.</summary>
public sealed class ModemControlState : IDisposable
{
    private readonly string own,peer;private readonly string? localNetworkId;private bool routePrepared,routeWritten;private PeerRouteConfiguration.Reply? routeReply;private readonly bool requestNetwork;private readonly Dictionary<long,PreparedModemSend> pending=new();
    private RilInitialization? ril;private DataCallSetup? setup;private int? modem;private long nextId;
    private bool? available,dataSwitch,dataService;private bool activatePrepared,activateWritten,setupPrepared,cleanupPrepared,disposed;
    private int admitUser,capabilityPrepared;private NetworkActivation.Response? activation;private DataCallSetup.Response? configuration;
    public ModemControlState(string ownDeviceId,string peerDeviceId,bool requestNetwork,string? localNetworkId=null)
    {RilEnvelope.ValidateContext(ownDeviceId,peerDeviceId,0);own=ownDeviceId;peer=peerDeviceId;this.requestNetwork=requestNetwork;this.localNetworkId=localNetworkId;}
    public PeerRouteConfiguration.Reply? PeerRouteReply=>routeReply;
    public PreparedModemSend PreparePeerRoute(AssignedSharingSource source)
    {
        ObjectDisposedException.ThrowIf(disposed,this);if(!CanAdmitUser||Configuration?.ConfigurationCandidate!=true||localNetworkId is null||routePrepared)throw new InvalidOperationException("Peer routing requires an owned active data context and one actual assigned source.");
        routePrepared=true;return Prepare(ModemSendPurpose.ConfigurePeerRoute,PeerRouteConfiguration.CreateRequest(source.Address));
    }
    public int ControlMessagesReceived{get;private set;}public int CapabilityResponsesWritten{get;private set;}
    public int RilPacketsReceived{get;private set;}public int RilResponsesWritten{get;private set;}
    public bool NetworkDeactivationWritten{get;private set;}
    public bool RilSupportWritten{get;private set;}public bool RilHandshakeResponseWritten{get;private set;}public bool RilHandshakeConfirmed=>ril?.HandshakeConfirmed==true&&RilHandshakeResponseWritten;
    public bool CanAdmitUser=>Volatile.Read(ref admitUser)==1;
    [JsonIgnore] public DataCallSetup.Response? Configuration=>Volatile.Read(ref configuration);
    private PreparedModemSend Prepare(ModemSendPurpose purpose,byte[] bytes)
    {
        if(pending.Count>=16){CryptographicOperations.ZeroMemory(bytes);throw new InvalidDataException("Modem send queue limit reached.");}
        var send=new PreparedModemSend(checked(++nextId),purpose,bytes);pending.Add(send.Id,send);return send;
    }
    public IReadOnlyList<PreparedModemSend> HandleControl(ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(disposed,this);
        if(message.Length<20||message.Length>65535||BinaryPrimitives.ReadInt32LittleEndian(message[16..])!=message.Length-20)throw new InvalidDataException("Invalid signal application envelope.");
        ControlMessagesReceived++;int receiver=BinaryPrimitives.ReadInt32LittleEndian(message[12..]);var effects=new List<PreparedModemSend>();
        if(receiver==1)
        {
            var offer=CapabilityNegotiation.ParseRequest(message);
            if(modem is not null&&modem!=offer.ModemId)throw new InvalidDataException("Authenticated modem selection changed.");
            if(capabilityPrepared>=3)throw new InvalidDataException("Capability response limit reached.");
            modem=checked((int)offer.ModemId);ril??=new RilInitialization(own,peer,modem.Value);capabilityPrepared++;
            effects.Add(Prepare(ModemSendPurpose.Capability,CapabilityNegotiation.CreateResponse(message)));
        }
        else if(receiver==7)
        {
            if(ril is null)throw new InvalidDataException("RIL data arrived before capability negotiation.");
            RilPacketsReceived++;byte[] bytes=message.ToArray();
            try
            {
                var action=ril.Handle(bytes);
                if(action.Response is not null)effects.Add(Prepare(action.MessageId==14023?ModemSendPurpose.RilSupport:ModemSendPurpose.RilHandshake,action.Response));
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        else if(receiver==3&&message.Length==94&&BinaryPrimitives.ReadUInt16LittleEndian(message[20..])==1)
        {
            if(!routeWritten||localNetworkId is null)throw new InvalidDataException("Unsolicited compact route reply.");
            var reply=PeerRouteConfiguration.ParseReply(message,localNetworkId);if(routeReply is not null&&routeReply!=reply)throw new InvalidDataException("Conflicting route replies.");routeReply=reply;
        }
        else if(receiver==3)
        {
            var observation=NetworkControl.Parse(message);
            if(observation.MessageId==14026)
            {
                if(!activateWritten)throw new InvalidDataException("Unsolicited activation response.");
                var result=NetworkActivation.ParseResponse(message);if(activation is not null&&activation!=result)throw new InvalidDataException("Conflicting network activation responses.");activation=result;
            }
            else if(observation.MessageId==12001)
            {
                if(setup is null)throw new InvalidDataException("Unsolicited data-call response.");
                Volatile.Write(ref configuration,setup.Observe(message));
            }
            else{available=observation.ServerAvailable??available;dataSwitch=observation.DataSwitchEnabled??dataSwitch;dataService=observation.DataServiceAvailable??dataService;}
        }
        effects.AddRange(Advance());return effects;
    }
    private IReadOnlyList<PreparedModemSend> Advance()
    {
        var effects=new List<PreparedModemSend>();
        if(requestNetwork&&!activatePrepared&&RilHandshakeConfirmed&&RilSupportWritten&&available==true&&dataSwitch==true&&dataService==true)
        {activatePrepared=true;effects.Add(Prepare(ModemSendPurpose.ActivateNetwork,NetworkActivation.CreateRequest(true)));}
        if(!cleanupPrepared&&requestNetwork&&RilHandshakeConfirmed&&RilSupportWritten&&activation?.Accepted==true)
        {
            Volatile.Write(ref admitUser,1);
            if(!setupPrepared)
            {
                if(modem is null)throw new InvalidOperationException("Selected modem is unavailable.");
                setup=new DataCallSetup(own,peer,modem.Value,(uint)RandomNumberGenerator.GetInt32(1,int.MaxValue));setupPrepared=true;
                effects.Add(Prepare(ModemSendPurpose.SetupDataCall,setup.CreateRequest()));
            }
        }
        return effects;
    }
    public IReadOnlyList<PreparedModemSend> MarkWritten(PreparedModemSend send)
    {
        ObjectDisposedException.ThrowIf(disposed,this);
        if(!pending.TryGetValue(send.Id,out var owned)||!ReferenceEquals(owned,send))throw new InvalidOperationException("Send completion is not an owned pending effect.");
        pending.Remove(send.Id);
        switch(send.Purpose)
        {
            case ModemSendPurpose.Capability:CapabilityResponsesWritten++;break;
            case ModemSendPurpose.RilSupport:RilSupportWritten=true;RilResponsesWritten++;break;
            case ModemSendPurpose.RilHandshake:RilResponsesWritten++;RilHandshakeResponseWritten=true;break;
            case ModemSendPurpose.ActivateNetwork:activateWritten=true;break;
            case ModemSendPurpose.SetupDataCall:setup!.MarkSent();break;
            case ModemSendPurpose.DeactivateNetwork:NetworkDeactivationWritten=true;break;
            case ModemSendPurpose.ConfigurePeerRoute:routeWritten=true;break;
            default:throw new InvalidOperationException("Unknown owned send purpose.");
        }
        return Advance();
    }
    public PreparedModemSend? PrepareCleanup()
    {
        ObjectDisposedException.ThrowIf(disposed,this);Volatile.Write(ref admitUser,0);
        if(!activatePrepared||cleanupPrepared)return null;cleanupPrepared=true;
        // Even an interrupted activation write may have reached the peer: attempt normal owned deactivation once.
        return Prepare(ModemSendPurpose.DeactivateNetwork,NetworkActivation.CreateRequest(false));
    }
    public object Metadata()=>new{ControlMessagesReceived,CapabilityResponsesWritten,RilPacketsReceived,RilResponsesWritten,RilSupportWritten,RilHandshakeResponseWritten,RilHandshakeConfirmed,
        networkActivationRequested=activateWritten,networkActivationAccepted=activation?.Accepted==true,dataCallRequestSent=setup?.Sent==true,
        dataCallConfigurationCandidate=Configuration?.ConfigurationCandidate==true,networkDeactivationWritten=NetworkDeactivationWritten,peerRouteRequested=routeWritten,peerRouteAccepted=routeReply?.Accepted==true,CanAdmitUser,fullCommunicationSharingReady=false};
    public void Dispose(){if(disposed)return;disposed=true;Volatile.Write(ref admitUser,0);foreach(var send in pending.Values)send.Dispose();pending.Clear();}
}
