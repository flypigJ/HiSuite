using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using Windows.Devices.WiFiDirect;
using Windows.Security.Credentials;

/// <summary>Owns only its temporary Windows GO publisher. No ICS, routing, firewall rule or peer acceptance.</summary>
internal sealed class OwnedWifiDirectGroup : IAsyncDisposable
{
    private readonly WiFiDirectAdvertisementPublisher publisher = new();
    private readonly WiFiDirectConnectionListener listener = new();
    private readonly TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private HashSet<string> activeBeforeStart = new(StringComparer.OrdinalIgnoreCase);
    private string? groupInterfaceId;
    private bool stopRequested;
    private string? allowedMac;
    private WiFiDirectDevice? connectedPeer,legacyEndpoint;
    private readonly object connectionGate=new();
    private readonly bool allowLegacyEndpoint;
    private int openingLegacy;
    internal bool LegacyEndpointReady=>legacyEndpoint is not null;
    private readonly CancellationTokenSource connectionsLifetime=new();
    private int accepting;
    internal Action<object>? PrivateConnectionDiagnostic {get;set;}
    internal bool PeerAssociationAccepted=>connectedPeer?.ConnectionStatus==WiFiDirectConnectionStatus.Connected;
    internal void AuthorizePeer(string mac)
    {
        if(mac.Length!=17 || !mac.Split(':').All(p=>p.Length==2 && p.All(char.IsAsciiHexDigit)))throw new ArgumentException("Invalid authenticated peer MAC.");
        allowedMac=mac.Replace(":","").ToUpperInvariant();
    }
    public ConcurrentQueue<object> Events {get;} = new();
    public bool Started {get;private set;}
    public bool StopConfirmed {get;private set;}
    public string Status=>publisher.Status.ToString();
    // Credentials intentionally stay private; do not log or serialize them.
    private readonly string ssid="DIRECT-"+Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
    private readonly string password=Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

    internal sealed class BusyException() : InvalidOperationException("Wi-Fi Direct is already in use.");

    private static bool IsBusy() => NetworkInterface.GetAllNetworkInterfaces().Any(n =>
        n.OperationalStatus == OperationalStatus.Up && NativeWlanReadOnly.IsWifiDirectGroup(n));

    internal static async Task<OwnedWifiDirectGroup> CreateAsync(CancellationToken token,
        bool allowLegacyEndpoint = false, Action? waiting = null)
    {
        // Never replace another system or user group.
        if (IsBusy())
        {
            if (waiting is null) throw new BusyException();
            waiting();
            if (!await WifiAvailability.WaitForDirectReleaseAsync(IsBusy, token)) throw new BusyException();
        }
        token.ThrowIfCancellationRequested();
        return new OwnedWifiDirectGroup(allowLegacyEndpoint);
    }

    private OwnedWifiDirectGroup(bool allowLegacyEndpoint)
    {
        this.allowLegacyEndpoint=allowLegacyEndpoint;
        publisher.StatusChanged+=OnStatus;
        listener.ConnectionRequested+=OnConnection;
        publisher.Advertisement.IsAutonomousGroupOwnerEnabled=true;
        publisher.Advertisement.LegacySettings.IsEnabled=true;
        publisher.Advertisement.LegacySettings.Ssid=ssid;
        publisher.Advertisement.LegacySettings.Passphrase=new PasswordCredential {Password=password};
    }
    private void OnStatus(WiFiDirectAdvertisementPublisher sender, WiFiDirectAdvertisementPublisherStatusChangedEventArgs e)
    {
        Events.Enqueue(new {timeUtc=DateTimeOffset.UtcNow,status=e.Status.ToString(),error=e.Error.ToString()});
        if(e.Status==WiFiDirectAdvertisementPublisherStatus.Started)started.TrySetResult();
        if(e.Status is WiFiDirectAdvertisementPublisherStatus.Stopped or WiFiDirectAdvertisementPublisherStatus.Aborted)
        {
            stopped.TrySetResult();
            if(!started.Task.IsCompleted)started.TrySetException(new InvalidOperationException("Owned Wi-Fi Direct group did not start."));
        }
    }
    private async void OnConnection(WiFiDirectConnectionListener sender,WiFiDirectConnectionRequestedEventArgs e)
    {
        try
        {
            using var request=e.GetConnectionRequest();var device=request.DeviceInformation;
            string? address=device.Properties.TryGetValue("System.Devices.Aep.DeviceAddress",out var addressObject)?addressObject as string:null;
            PrivateConnectionDiagnostic?.Invoke(new {deviceId=device.Id,deviceAddress=address,propertyNames=device.Properties.Keys.ToArray()});
            var found=System.Text.RegularExpressions.Regex.Matches(device.Id,@"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])")
                .Select(m=>m.Value.Replace(":","").Replace("-","").ToUpperInvariant()).ToList();
            if(address is not null)found.Add(address.Replace(":","").Replace("-","").ToUpperInvariant());
            bool matched=allowedMac is not null && found.Contains(allowedMac,StringComparer.Ordinal);
            bool legacy=allowLegacyEndpoint && System.Text.RegularExpressions.Regex.IsMatch(device.Id,@"(?i)^WiFiDirect#(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}_LegacyPendingRequest$");
            if((!matched && !legacy) || stopRequested)
            {Events.Enqueue(new {timeUtc=DateTimeOffset.UtcNow,kind="UnsolicitedConnectionDeclined",authenticatedMacMatched=matched,expectedMacConfigured=allowedMac is not null,macCandidates=found.Count});return;}
            bool alreadyPending=legacy ? Interlocked.CompareExchange(ref openingLegacy,1,0)!=0 : Interlocked.CompareExchange(ref accepting,1,0)!=0;
            if(alreadyPending)
            {Events.Enqueue(new {timeUtc=DateTimeOffset.UtcNow,kind="UnsolicitedConnectionDeclined",authenticatedMacMatched=matched,expectedMacConfigured=allowedMac is not null,macCandidates=found.Count});return;}
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(connectionsLifetime.Token);timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var peer=await WiFiDirectDevice.FromIdAsync(device.Id).AsTask(timeout.Token);
            if(peer is null)throw new InvalidOperationException("Authenticated peer association did not return a device.");
            lock(connectionGate)
            {
                if(stopRequested){peer.Dispose();return;}
                if(legacy)legacyEndpoint=peer;else connectedPeer=peer;
            }
            Events.Enqueue(new {timeUtc=DateTimeOffset.UtcNow,kind=legacy?"OwnedLegacyEndpointOpened":"AuthenticatedMacAssociationAccepted",connected=peer.ConnectionStatus==WiFiDirectConnectionStatus.Connected,endpointPairs=peer.GetConnectionEndpointPairs().Count,peerIdentityAuthenticated=false});
        }
        catch(Exception error){Events.Enqueue(new {timeUtc=DateTimeOffset.UtcNow,kind="ConnectionRequestFailure",errorType=error.GetType().Name,hresult=error.HResult});Interlocked.Exchange(ref accepting,0);}
    }
    internal sealed class PrivateConfiguration
    {
        internal required string Ssid, Passphrase, Mac, InterfaceId;
        internal required System.Net.IPAddress Address;
        internal required uint Channel;
        public override string ToString()=>"<private-owned-GO-configuration>";
    }
    internal PrivateConfiguration GetPrivateConfiguration()
    {
        if(!Started || stopRequested || publisher.Status!=WiFiDirectAdvertisementPublisherStatus.Started)
            throw new InvalidOperationException("Owned GO is not running.");
        var candidates = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            n.OperationalStatus == OperationalStatus.Up &&
            (groupInterfaceId is null
                ? !activeBeforeStart.Contains(n.Id)
                : string.Equals(groupInterfaceId, n.Id, StringComparison.OrdinalIgnoreCase)) &&
            NativeWlanReadOnly.IsWifiDirectGroupOwner(n)).ToArray();
        if(candidates.Length!=1)throw new InvalidOperationException("Owned GO interface is ambiguous.");
        var nic=candidates[0];var channel=NativeWlanReadOnly.Channel(nic.Id);
        var addresses=nic.GetIPProperties().UnicastAddresses.Where(a=>a.Address.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork &&
            a.Address.GetAddressBytes()[0] is not (0 or 127 or 169)).ToArray();
        byte[] mac=nic.GetPhysicalAddress().GetAddressBytes();
        if(addresses.Length!=1 || mac.Length!=6 || channel is not {Error:0,Value:>0})throw new InvalidOperationException("Owned GO IP, MAC or channel is not ready.");
        groupInterfaceId = nic.Id;
        return new(){Ssid=ssid,Passphrase=password,Mac=string.Join(":",mac.Select(b=>b.ToString("X2"))),InterfaceId=nic.Id,Address=addresses[0].Address,Channel=channel.Value!.Value};
    }
    internal async Task<PrivateConfiguration> WaitForConfigurationAsync(CancellationToken token)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            token.ThrowIfCancellationRequested();
            try { return GetPrivateConfiguration(); }
            catch (InvalidOperationException) when (Status == "Started" && elapsed.Elapsed < TimeSpan.FromSeconds(5))
            { await Task.Delay(15, token); }
        }
    }
    public async Task StartAsync(CancellationToken token)
    {
        if(Started || stopRequested)throw new InvalidOperationException("An owned group cannot be restarted.");
        var active = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up).ToArray();
        if (active.Any(NativeWlanReadOnly.IsWifiDirectGroup)) throw new BusyException();
        activeBeforeStart = active.Select(n => n.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        token.ThrowIfCancellationRequested();
        publisher.Start();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(12),token);
        Started=true;
    }
    public async ValueTask DisposeAsync()
    {
        if(stopRequested)return;
        WiFiDirectDevice? peer,legacy;
        lock(connectionGate){stopRequested=true;peer=connectedPeer;legacy=legacyEndpoint;connectedPeer=null;legacyEndpoint=null;}
        connectionsLifetime.Cancel();peer?.Dispose();legacy?.Dispose();
        try
        {
            publisher.Stop();
            if(publisher.Status is not (WiFiDirectAdvertisementPublisherStatus.Stopped or WiFiDirectAdvertisementPublisherStatus.Aborted))
                await stopped.Task.WaitAsync(TimeSpan.FromSeconds(5));
            StopConfirmed=publisher.Status is WiFiDirectAdvertisementPublisherStatus.Stopped or WiFiDirectAdvertisementPublisherStatus.Aborted;
        }
        finally {publisher.StatusChanged-=OnStatus;listener.ConnectionRequested-=OnConnection;GC.KeepAlive(listener);}
    }
}
