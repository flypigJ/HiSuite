using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HwCommShare.Independent;

// This probe stops at the authenticated offer. It does not switch WLAN or claim usable sharing.
internal static class PeerGoProbe
{
    internal sealed record Offer(string Ssid,string OwnerMac,string Bssid,string Passphrase,int Frequency,IPAddress OwnerIp,IPAddress ClientIp,int AuthPort);
    private static bool Mac(string s)=>s.Length==17&&s.Split(':').All(x=>x.Length==2&&x.All(char.IsAsciiHexDigit))&&(Convert.ToByte(s[..2],16)&1)==0&&s!="00:00:00:00:00:00";
    internal static byte[] Request(string ownMac,int frequency)
    {
        if(!Mac(ownMac)||frequency!=0&&!(frequency is >=2412 and <=2484 or >=5000 and <=5885))throw new ArgumentException("Actual station identity/channel required.");
        return JsonSerializer.SerializeToUtf8Bytes(new{KEY_COMMAND_TYPE=8,KEY_VERSION=2,KEY_CONTENT_TYPE=2,KEY_BRIDGE_SUPPORTED=false,KEY_ROLE=5,KEY_EXPECTED_ROLE=3,KEY_GO_MAC="",KEY_GC_CHANNEL_LIST=frequency>=5000?((frequency-5000)/5).ToString(CultureInfo.InvariantCulture):"",KEY_STATION_FREQUENCY=frequency,KEY_WIDE_BAND_SUPPORTED=false,KEY_SELF_WIFI_CONFIG="",KEY_MAC=ownMac.ToLowerInvariant(),KEY_GC_MAC=ownMac.ToLowerInvariant()});
    }
    internal static Offer ParseOffer(ReadOnlySpan<byte> payload,string peerMac,string ownMac)
    {
        if(payload.Length is <2 or >WifiDirectNegotiation.MaximumJsonBytes)throw new InvalidDataException("Invalid GO offer size.");
        if(payload[^1]==0)payload=payload[..^1];using var document=JsonDocument.Parse(payload.ToArray(),new JsonDocumentOptions{MaxDepth=8});var root=document.RootElement;
        if(root.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Expected GO offer object.");
        var names=new HashSet<string>(StringComparer.Ordinal);foreach(var item in root.EnumerateObject())if(!names.Add(item.Name))throw new InvalidDataException("Duplicate GO offer field.");
        string Text(string key)=>root.GetProperty(key).GetString()??throw new InvalidDataException("Missing GO offer text.");
        if(root.GetProperty("KEY_COMMAND_TYPE").GetInt32()!=9||root.GetProperty("KEY_CONTENT_TYPE").GetInt32()!=1)throw new InvalidDataException("Not a GO offer.");
        if(root.TryGetProperty("KEY_RESULT",out var result)&&result.GetInt32()!=0)throw new InvalidDataException("Peer declined GO negotiation.");
        if(!Mac(peerMac)||!Mac(ownMac)||!Text("KEY_MAC").Equals(peerMac,StringComparison.OrdinalIgnoreCase)||!Text("KEY_GO_MAC").Equals(peerMac,StringComparison.OrdinalIgnoreCase)||!Text("KEY_GC_MAC").Equals(ownMac,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("GO offer identity does not match authenticated query/client.");
        var fields=Text("KEY_GROUP_CONFIG").Split('\n');
        if(fields.Length is not(4 or 5)||Encoding.UTF8.GetByteCount(fields[0]) is <1 or >32||fields[0].Any(char.IsControl)||!Mac(fields[1])||fields[2].Length is <8 or >63||fields[2].Any(c=>c<' '||c>'~')||!int.TryParse(fields[3],NumberStyles.None,CultureInfo.InvariantCulture,out int frequency)||!(frequency is >=2412 and <=2484 or >=5000 and <=5885)||(fields.Length==5&&fields[4] is not("0" or "1")))throw new InvalidDataException("Invalid negotiated GO group configuration.");
        IPAddress Address(string key){string text=Text(key);if(!IPAddress.TryParse(text,out var ip)||ip.ToString()!=text)throw new InvalidDataException("Invalid negotiated IPv4 address.");TcpDirectProtocol.ValidateAddress(ip);return ip;}
        var owner=Address("KEY_GO_IP");var client=Address("KEY_GC_IP");int port=root.GetProperty("KEY_GO_PORT").GetInt32();
        if(owner.Equals(client)||port is <1 or >65535)throw new InvalidDataException("Invalid negotiated endpoint.");
        return new(fields[0],peerMac.ToLowerInvariant(),fields[1].ToLowerInvariant(),fields[2],frequency,owner,client,port);
    }
    internal static int SelfTest()
    {
        const string own="02:00:00:00:00:01",peer="02:00:00:00:00:02";
        using var request=JsonDocument.Parse(Request(own,5220));if(request.RootElement.GetProperty("KEY_ROLE").GetInt32()!=5||request.RootElement.GetProperty("KEY_EXPECTED_ROLE").GetInt32()!=3)throw new Exception("GC role request failed.");
        byte[] Fixture(string mac=peer,int port=32123)=>JsonSerializer.SerializeToUtf8Bytes(new{KEY_COMMAND_TYPE=9,KEY_CONTENT_TYPE=1,KEY_MAC=mac,KEY_GO_MAC=mac,KEY_GC_MAC=own,KEY_GROUP_CONFIG=$"DIRECT-test\n{mac}\nsynthetic-password\n5220\n1",KEY_GO_IP="192.0.2.1",KEY_GC_IP="192.0.2.2",KEY_GO_PORT=port});
        if(ParseOffer(Fixture(),peer,own).AuthPort!=32123)throw new Exception("GO offer parsing failed.");
        void Reject(Action f){try{f();}catch(Exception e)when(e is InvalidDataException or ArgumentException){return;}throw new Exception("Invalid GO offer accepted.");}
        Reject(()=>ParseOffer(Fixture("02:00:00:00:00:03"),peer,own));Reject(()=>ParseOffer(Fixture(port:0),peer,own));Reject(()=>Request("01:00:00:00:00:01",5220));Reject(()=>Request(own,-1));
        var text=Encoding.UTF8.GetString(Fixture());Reject(()=>ParseOffer(Encoding.UTF8.GetBytes(text.Insert(1,"\"KEY_COMMAND_TYPE\":9,")),peer,own));
        var four=System.Text.Json.Nodes.JsonNode.Parse(Fixture())!;four["KEY_GROUP_CONFIG"]="DIRECT-test\n02:00:00:00:00:04\nsynthetic-password\n5220";
        if(ParseOffer(Encoding.UTF8.GetBytes(four.ToJsonString()),peer,own).Bssid!="02:00:00:00:00:04")throw new Exception("Distinct GO interface BSSID rejected.");
        four["KEY_GROUP_CONFIG"]="DIRECT-test\n01:00:00:00:00:04\nsynthetic-password\n5220";Reject(()=>ParseOffer(Encoding.UTF8.GetBytes(four.ToJsonString()),peer,own));return 9;
    }
    internal static async Task<int> RunAsync(string[] args)
    {
        var options=new Dictionary<string,string>();
        for(int i=0;i<args.Length;i+=2)
            if(i+1>=args.Length||!args[i].StartsWith("--")||!options.TryAdd(args[i][2..],args[i+1]))throw new ArgumentException("Unique option/value pairs required.");
        bool Flag(string name)=>options.GetValueOrDefault(name,"false")=="true";
        bool sharedControl=Flag("shared-control"),probeDirect=Flag("tcp-direct")||sharedControl,probeClient=Flag("p2p-client-auth"),join=Flag("join-peer-go"),assignAddress=Flag("assign-peer-address"),internetCheck=Flag("internet-check");
        int seconds=int.Parse(options.GetValueOrDefault("station-seconds","20"),NumberStyles.None,CultureInfo.InvariantCulture);
        if(seconds is <20 or >60)throw new ArgumentOutOfRangeException(nameof(seconds));
        string controlSource=options.GetValueOrDefault("control-source","default");
        if(controlSource is not("default" or "negotiated"))throw new ArgumentException("Expected default or negotiated control source.");
        bool bindNegotiated=controlSource=="negotiated";
        if(probeDirect&&!probeClient||probeClient&&!join||assignAddress&&!join||bindNegotiated&&(!assignAddress||!probeClient)||sharedControl&&!bindNegotiated)throw new ArgumentException("Requested station stage has missing explicit prerequisites.");
        string output=Path.GetFullPath(options["output"]),privateDirectory=Path.GetFullPath(options["capture-private"]);Directory.CreateDirectory(privateDirectory);
        var events=new System.Collections.Concurrent.ConcurrentQueue<object>();
        var report=new Dictionary<string,object?>{["timeUtc"]=DateTimeOffset.UtcNow,["fullCommunicationSharingReady"]=false,["wlanChanged"]=false,["events"]=events};
        bool offered=false,clientAuthenticated=false,directVerified=false,configurationObserved=false,peerRouteAccepted=false,internetVerified=false;
        PrivilegedStationAddressBroker? addressBroker=null;IndependentBinding? binding=null;
        using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(seconds+45));Console.CancelKeyPress+=(_,e)=>{e.Cancel=true;stop.Cancel();};
        try
        {
            var station=NetworkInterface.GetAllNetworkInterfaces().Where(x=>x.NetworkInterfaceType==NetworkInterfaceType.Wireless80211&&x.OperationalStatus==OperationalStatus.Up&&!x.Description.Contains("Wi-Fi Direct",StringComparison.Ordinal)&&x.GetPhysicalAddress().GetAddressBytes().Length==6).Select(nic=>new{nic,channel=NativeWlanReadOnly.Channel(nic.Id)}).Single(x=>x.channel.Error==0&&x.channel.Value>0);
            var nic=station.nic;Guid stationId=Guid.Parse(nic.Id);string ownMac=string.Join(':',nic.GetPhysicalAddress().GetAddressBytes().Select(x=>x.ToString("x2")));int frequency=WifiDirectGoCodec.Frequency(station.channel.Value!.Value);
            events.Enqueue(new{kind="ActualWlanIdentitySelected",ifIndex=nic.GetIPProperties().GetIPv4Properties().Index,stationFrequency=frequency});
            if(assignAddress){addressBroker=await PrivilegedStationAddressBroker.StartAsync(stop.Token);events.Enqueue(new{kind="StationAddressHelperAuthorized",pairingKeysSent=false});}
            var identity=new IndependentIdentityStore(options["state"]).ReadIdentity();IndependentBinding activeBinding=new IndependentBindingStore(options["state"]).Read();binding=activeBinding;
            string target=File.ReadAllText(options["target-file"]).Trim();if(target.Length!=17||target.Split(':').Any(x=>x.Length!=2||!x.All(char.IsAsciiHexDigit)))throw new ArgumentException("Invalid existing Bluetooth target.");ulong address=ulong.Parse(target.Replace(":",""),NumberStyles.HexNumber,CultureInfo.InvariantCulture);
            using var transport=await WindowsRfcommTransport.ConnectAsync(address,SoftBusFrames.ServiceId,TimeSpan.FromSeconds(15),stop.Token);
            report["authentication"]=await IndependentAuthentication.RunAsync(transport,identity,activeBinding,stop.Token,continuation:async(context,token)=>
            {
                using var life=CancellationTokenSource.CreateLinkedTokenSource(token);life.CancelAfter(TimeSpan.FromSeconds(seconds+15));
                using var inbox=new BrSessionInbox(transport);Task<ConnectionFrame>? read=null;Task? stationWork=null;DateTimeOffset? retry=context.ReferenceRetryAt;string? peerMac=null;bool requested=false,disconnectWritten=false;
                var linkControl = new BrP2pControl(transport, context.Key, context.AuthSequence);
                async Task RunStation(Offer offer)
                {
                    if(addressBroker is not null)await addressBroker.ArmAsync(stationId,ownMac,offer,seconds,life.Token);
                    report["wlanSwitchAttempted"]=true;report["wlanChanged"]=null;WlanStationLease? wlan=null;
                    try
                    {
                        wlan=await WlanStationLease.JoinAsync(stationId,offer,seconds,phase=>File.AppendAllText(Path.Combine(privateDirectory,"wlan-phase.jsonl"),JsonSerializer.Serialize(new{timeUtc=DateTimeOffset.UtcNow,phase})+Environment.NewLine),life.Token);
                        report["wlanChanged"]=wlan.ConnectRequested;report["stationBeforeAddress"]=await wlan.InspectAsync(offer,!probeClient,life.Token);
                        if(addressBroker is not null){await addressBroker.ApplyAsync(life.Token);events.Enqueue(new{kind="NegotiatedGcAddressPreferred",dhcpChanged=false,defaultRouteAdded=false});report["stationInspection"]=await wlan.InspectAsync(offer,!probeClient,life.Token);}else report["stationInspection"]=report["stationBeforeAddress"];
                        File.WriteAllText(Path.Combine(privateDirectory,"station-network-private.json"),JsonSerializer.Serialize(wlan.PrivateSnapshot()));
                        if(probeClient)
                        {
                            using var tcp=new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetwork);
                            if(bindNegotiated)tcp.Client.Bind(new IPEndPoint(offer.ClientIp,0));
                            await tcp.ConnectAsync(offer.OwnerIp,offer.AuthPort,life.Token);tcp.NoDelay=true;
                            var actualLocal=((IPEndPoint)tcp.Client.LocalEndPoint!).Address;var liveNic=NetworkInterface.GetAllNetworkInterfaces().Single(x=>x.Id==nic.Id);
                            if(!liveNic.GetIPProperties().UnicastAddresses.Any(x=>x.Address.Equals(actualLocal)&&x.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred)||!actualLocal.GetAddressBytes().Take(3).SequenceEqual(offer.OwnerIp.GetAddressBytes().Take(3)))throw new InvalidOperationException("Client socket is not using an actual preferred station source.");
                            string activeMac=string.Join(':',liveNic.GetPhysicalAddress().GetAddressBytes().Select(x=>x.ToString("x2")));
                            events.Enqueue(new{kind="ActualP2pClientSocketConnected",sourceBindingUsed=bindNegotiated,sourceOnOwnedStation=true,sourceIsNegotiatedGc=actualLocal.Equals(offer.ClientIp),localMacMatchesRequest=activeMac==ownMac});
                            System.Net.Sockets.TcpListener? advertisedBusiness=null;byte[]? clientNodeInfo=null;
                            if(sharedControl&&Flag("p2p-profile"))
                            {
                                advertisedBusiness=new System.Net.Sockets.TcpListener(actualLocal,0);advertisedBusiness.Start(4);
                                var profile=LocalP2pServiceProfile.FromClientConnection(tcp,advertisedBusiness,activeMac);
                                ReadOnlyMemory<byte> original=context.OwnNodeInfo;if(original.Span[^1]==0)original=original[..^1];using var node=JsonDocument.Parse(original);
                                var ownNode=BrNodeInfoCodec.CreateOwnNodeInfo(identity.DeviceId,ownNetworkId:node.RootElement.GetProperty("NETWORK_ID").GetString(),ownBluetoothAddress:transport.LocalBluetoothAddress,p2pServices:profile);clientNodeInfo=ownNode.Payload;report["stationP2pProfile"]=profile.Metadata();
                            }
                            try
                            {
                            var authentication=await P2pTcpAuthenticationClient.RunAsync(tcp.GetStream(),identity,activeBinding,context.PeerUuid,clientNodeInfo is null?context.OwnNodeInfo:clientNodeInfo,actualLocal,offer.OwnerIp,activeMac,offer.OwnerMac,life.Token,Path.Combine(privateDirectory,"p2p-client-auth"),continuation:probeDirect?async(authenticated,ct)=>
                            {
                                using var user=System.Security.Principal.WindowsIdentity.GetCurrent();int uid=int.Parse(user.User!.Value.Split('-')[^1],CultureInfo.InvariantCulture);
                                if(!sharedControl)
                                {
                                    var value=await TcpDirectChannelProbe.RunAsync(authenticated,actualLocal,offer.OwnerIp,identity.SoftBusUuid,context.PeerUuid,Environment.ProcessId,uid,ct,Path.Combine(privateDirectory,"tcp-direct-client"));
                                    if(value is not TcpDirectProbeResult direct)throw new InvalidOperationException("Unexpected direct probe result.");directVerified=direct.EndpointVerified&&direct.TcpConnected&&direct.SessionOpenVerified;return value;
                                }
                                using var sharingLife=CancellationTokenSource.CreateLinkedTokenSource(ct);var userDone=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                                var business=advertisedBusiness??new System.Net.Sockets.TcpListener(actualLocal,0);if(!business.Server.IsBound)business.Start(4);
                                try
                                {
                                    var shared=new PairedSharingSession(context,inbox,business,uid,true,async(application,network,userToken)=>
                                    {
                                        try
                                        {
                                            while(network.Configuration is null)await Task.Delay(50,userToken);
                                            var configuration=network.Configuration;if(configuration?.ConfigurationCandidate!=true)throw new InvalidDataException("No validated cellular configuration.");configurationObserved=true;
                                            File.WriteAllText(Path.Combine(privateDirectory,"shared-configuration-private.json"),JsonSerializer.Serialize(configuration));
                                            using var outgoing=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Dgram,System.Net.Sockets.ProtocolType.Udp);outgoing.Connect(new IPEndPoint(IPAddress.Parse("1.1.1.1"),53));
                                            var dataAddress=((IPEndPoint)outgoing.LocalEndPoint!).Address;var source=AssignedStationSource.FromOwnedAssociation(stationId,dataAddress,offer.OwnerIp,activeMac,()=>wlan.IsAssociated);
                                            events.Enqueue(new{kind="ActualStationInternetSourceSelected",sourceIsControlAddress=dataAddress.Equals(actualLocal),sourceBindingUsed=false});
                                            var reply=await network.ConfigurePeerRouteAsync(source,userToken);peerRouteAccepted=reply.Accepted;report["stationPeerRoute"]=new{reply.Result,reply.Accepted,dataSourceIsControlAddress=dataAddress.Equals(actualLocal)};
                                            if(!reply.Accepted)throw new InvalidOperationException("Phone rejected the real station Internet source.");
                                            if(internetCheck){var check=await StationInternetProbe.RunAsync(stationId,offer,()=>wlan.IsAssociated,userToken);report["stationInternet"]=check;internetVerified=check.DefaultInternetVerified;}
                                        }
                                        catch(Exception error){events.Enqueue(new{kind="StationSharedUserStopped",type=error.GetType().Name,method=error.TargetSite?.Name});throw;}
                                        finally{userDone.TrySetResult();}
                                    });
                                    var running = linkControl.WithLinkAsync(authenticated, activeMac,
                                        () => !sharingLife.IsCancellationRequested && wlan.IsAssociated,
                                        lease => shared.RunAsync(authenticated, lease, sharingLife.Token));
                                    if(await Task.WhenAny(running,userDone.Task)==userDone.Task)sharingLife.Cancel();
                                    var result=await running;directVerified=result.InitialTcpDirectVerified;report["stationSharedSession"]=result;return result;
                                }
                                finally{business.Stop();}
                            }:null);
                            report["p2pClientAuthentication"]=authentication;clientAuthenticated=authentication.Authenticated&&authentication.LinkHandshakeWritten;
                            }
                            finally{advertisedBusiness?.Stop();if(clientNodeInfo is not null)CryptographicOperations.ZeroMemory(clientNodeInfo);}

                        }
                        if(internetCheck&&!sharedControl){var check=await StationInternetProbe.RunAsync(stationId,offer,()=>wlan.IsAssociated,life.Token);report["stationInternet"]=check;internetVerified=check.DefaultInternetVerified;}
                    }
                    catch(Exception error)
                    {
                        if(error.Data["WlanLease"] is object cleanup)report["wlanLease"]=cleanup;
                        events.Enqueue(new{kind="StationWorkFailed",type=error.GetType().Name,method=error.TargetSite?.Name,nativeError=error is System.ComponentModel.Win32Exception native?(int?)native.NativeErrorCode:null});throw;
                    }
                    finally
                    {
                        if(addressBroker is not null){await addressBroker.DisposeAsync();report["stationAddressHelper"]=addressBroker.Metadata();}
                        if(wlan is not null){await wlan.DisposeAsync();report["wlanLease"]=wlan.Metadata();}
                    }
                }
                try
                {
                    await linkControl.QueryInterfaceAsync(life.Token);
                    while(!life.IsCancellationRequested)
                    {
                        if(stationWork?.IsCompleted==true){await stationWork;break;}
                        read??=transport.ReadFrameAsync(TimeSpan.FromSeconds(seconds+20),life.Token);
                        var tick=Task.Delay(100,life.Token);
                        var ready=stationWork is null?await Task.WhenAny(read,tick):await Task.WhenAny(read,tick,stationWork);
                        if(ready==stationWork)continue;
                        if(ready!=read)
                        {
                            life.Token.ThrowIfCancellationRequested();
                            if(retry is not null&&DateTimeOffset.UtcNow>=retry){await transport.WriteFrameAsync(context.Control.CreateReferenceRetry(),TimeSpan.FromSeconds(3),life.Token);retry=null;}
                            continue;
                        }
                        var frame=await read;read=null;
                        if(frame.Module==BrControl.Module)
                        {
                            var control=context.Control.Handle(frame);if(control.Response is not null)await transport.WriteFrameAsync(control.Response,TimeSpan.FromSeconds(3),life.Token);
                            if(control.Disposition==BrControlDisposition.ReferenceRetryRequired)retry=DateTimeOffset.UtcNow+BrControl.ReferenceRetryDelay;
                            if(control.Disposition is BrControlDisposition.CloseRequested or BrControlDisposition.Invalid or BrControlDisposition.Unsupported)throw new IOException("BR control stopped station lifetime.");continue;
                        }
                        if(frame.Module==13){inbox.Post(frame);continue;}
                        if(frame.Module!=14)continue;var inner=SoftBusFrames.DecodeAuthentication(frame.Payload);if(inner.DataType!=WifiDirectNegotiation.ConnectionDataType||inner.Module!=15)continue;
                        if (await linkControl.ReceiveAsync(frame, events.Enqueue, life.Token) is not { } message) continue;
                        var (command, response, plain) = message;
                        try
                        {
                            if(command==31&&!requested)
                            {
                                var peer=WifiDirectNegotiation.ParseInterfaceResponse(plain);if(!peer.MacPresent)throw new InvalidDataException("Peer has no P2P MAC.");peerMac=peer.Mac;requested=true;await linkControl.SendAsync(Request(ownMac,frequency),life.Token);events.Enqueue(new{kind="NormalGcRoleRequested",command=8,actualRole=5,expectedRole=3});
                            }
                            else if(command==9&&requested&&stationWork is null)
                            {
                                if(response is int result && result!=0){events.Enqueue(new{kind="PeerGoDeclined",result});break;}
                                File.WriteAllBytes(Path.Combine(privateDirectory,"peer-go-offer-private.json"),plain);var offer=ParseOffer(plain,peerMac!,ownMac);offered=true;events.Enqueue(new{kind="AuthenticatedPeerGoOfferVerified",offer.Frequency,authPortPresent=true,addressesValid=true,peerMacMatches=true});
                                if(!join)break;stationWork=RunStation(offer);
                            }
                            else events.Enqueue(new{kind="OtherP2pCommand",command});
                        }
                        finally{CryptographicOperations.ZeroMemory(plain);}
                    }
                }
                finally
                {
                    life.Cancel();if(stationWork is not null){try{await stationWork;}catch(Exception error){events.Enqueue(new{kind="StationTaskEnded",type=error.GetType().Name});}}
                    if(requested){try{using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(3));await linkControl.SendAsync(WifiDirectGoCodec.Disconnect(ownMac),cleanup.Token);disconnectWritten=true;}catch(Exception error){events.Enqueue(new{kind="DisconnectWriteFailed",type=error.GetType().Name});}}
                    inbox.Complete();if(read is not null){try{await read;}catch{}}
                    report["peerGroupDisconnectWritten"]=disconnectWritten;report["physicalBrReadStatistics"]=transport.GetReadStatistics();report["routedBrFrames"]=inbox.PostedFrames;report["consumedBrFrames"]=inbox.ReceivedFrames;
                }
                return new{peerGoOfferObserved=offered,requestWritten=requested,wlanChanged=report["wlanChanged"]};
            });
        }
        catch(Exception error){report["error"]=new{type=error.GetType().Name,method=error.TargetSite?.Name};}
        finally
        {
            if(addressBroker is not null){await addressBroker.DisposeAsync();report["stationAddressHelper"]=addressBroker.Metadata();}
            if(binding is not null)CryptographicOperations.ZeroMemory(binding.OwnEd25519Seed);
            report["peerGoOfferObserved"]=offered;report["p2pClientAuthenticationVerified"]=clientAuthenticated;report["tcpDirectClientVerified"]=directVerified;report["stationNetworkConfigurationObserved"]=configurationObserved;report["stationPeerRouteAccepted"]=peerRouteAccepted;report["stationDefaultInternetVerified"]=internetVerified;
            File.WriteAllText(output,JsonSerializer.Serialize(report,new JsonSerializerOptions{WriteIndented=true}));
        }
        Console.WriteLine(JsonSerializer.Serialize(new{output,peerGoOfferObserved=offered,clientAuthenticated,directVerified,internetVerified,fullCommunicationSharingReady=false}));
        return offered&&(!join||report.ContainsKey("stationInspection"))&&(!probeClient||clientAuthenticated)&&(!probeDirect||directVerified)&&(!sharedControl||configurationObserved&&peerRouteAccepted)&&(!internetCheck||internetVerified)?0:3;
    }
}
