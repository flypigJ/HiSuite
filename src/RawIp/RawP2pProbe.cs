using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace HwCommShare.RawIp;

public sealed record RawProbeResult(bool RawArpRoundTrip, bool RawDnsRoundTrip, int FramesInjected,
    int FramesCaptured, int LinkType, int ActivationWarning, int DnsResponseCode, int DnsAnswers, bool DnsTruncated)
{
    public bool RawTransportGatePassed => RawArpRoundTrip && RawDnsRoundTrip && DnsResponseCode == 0 && DnsAnswers > 0 && !DnsTruncated;
    public bool FullCommunicationSharingReady => false;
    public int OutboundSocketSends => 0;
    [JsonIgnore] public VerifiedRawLink? Link { get; init; }
    [JsonIgnore] public byte[]? DnsPayload { get; init; }
}

public sealed class VerifiedRawLink
{
    internal VerifiedRawLink(Guid id, IPAddress source, IPAddress peer, IPAddress dns, byte[] ownMac, byte[] peerMac, Action ensureOwned)
    { InterfaceId=id; Source=source; Peer=peer; Dns=dns; OwnMac=ownMac; PeerMac=peerMac; EnsureOwned=ensureOwned; }
    internal Guid InterfaceId { get; }
    internal IPAddress Source { get; }
    internal IPAddress Peer { get; }
    internal IPAddress Dns { get; }
    internal byte[] OwnMac { get; }
    internal byte[] PeerMac { get; }
    internal Action EnsureOwned { get; }
}

/// <summary>Only runs inside the authenticated, accepted-5502 lifetime supplied by its caller.</summary>
public sealed record RawProbeProgress(string Phase, int FramesInjected, int FramesCaptured);

public static class RawP2pProbe
{
    public static async Task<RawProbeResult> RunAsync(Guid interfaceId, IPAddress source, IPAddress peer,
        IPAddress dns, string host, Func<bool> stillOwned, CancellationToken cancellation, Action<RawProbeProgress>? observe = null,
        Action<string, byte[]>? observeFrame = null)
    {
        if (source.AddressFamily != AddressFamily.InterNetwork || peer.AddressFamily != AddressFamily.InterNetwork || dns.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException("The raw feasibility probe supports IPv4 only.");
        void CheckOwnership()
        {
            cancellation.ThrowIfCancellationRequested();
            if (!stillOwned()) throw new IOException("Authenticated GO ownership ended during the raw probe.");
            var live = FindInterface(interfaceId, source);
            if (live.OperationalStatus != OperationalStatus.Up) throw new WifiDirectDisconnectedException("The owned GO interface is down.");
        }
        CheckOwnership();
        byte[] mac = FindInterface(interfaceId, source).GetPhysicalAddress().GetAddressBytes();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        // This socket reserves a real port to prevent the host sending ICMP port-unreachable.
        // It never sends or connects; all query bytes are injected through Npcap.
        using var reservation = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
        reservation.Bind(new IPEndPoint(source, 0));
        ushort port = checked((ushort)((IPEndPoint)reservation.LocalEndPoint!).Port);
        string filter = $"arp or (ip and src host {dns} and dst host {source} and udp src port 53 and dst port {port})";
        using var capture = NpcapSession.Open(interfaceId, filter);
        int injected = 0, captured = 0;
        observe?.Invoke(new("capture-opened", injected, captured));
        async Task<byte[]> WaitFor(string phaseName, byte[] request, Func<byte[], bool> match)
        {
            var phase = Stopwatch.StartNew();
            int attempts = 0;
            while (phase.Elapsed < TimeSpan.FromSeconds(5))
            {
                budget.Token.ThrowIfCancellationRequested(); CheckOwnership();
                if (attempts < 3 && phase.Elapsed >= TimeSpan.FromSeconds(attempts))
                { capture.Send(request); injected++; attempts++; observeFrame?.Invoke(phaseName + "-tx", request); observe?.Invoke(new(phaseName + "-injected", injected, captured)); }
                // Bound each drain so continuous background ARP cannot starve cancellation.
                for (int i = 0; i < 64; i++)
                {
                    byte[]? frame = capture.Read();
                    if (frame is null) break;
                    captured++;
                    if (captured <= 32) observeFrame?.Invoke(phaseName + "-capture", frame);
                    if (match(frame)) { observe?.Invoke(new(phaseName + "-matched", injected, captured)); return frame; }
                }
                await Task.Delay(10, budget.Token);
            }
            observe?.Invoke(new(phaseName + "-timeout", injected, captured));
            throw new TimeoutException($"No matching raw P2P {phaseName} response within the bounded probe. No socket fallback attempted.");
        }
        byte[] arp = await WaitFor("arp", PacketCodec.ArpRequest(mac, source, peer),
            frame => PacketCodec.MatchArpReply(frame, mac, source, peer) is not null);
        byte[] peerMac = PacketCodec.MatchArpReply(arp, mac, source, peer)!;
        byte[] question = PacketCodec.DnsQuestion(host, (ushort)RandomNumberGenerator.GetInt32(0, 65536));
        byte[] dnsReply = await WaitFor("dns", PacketCodec.UdpFrame(mac, peerMac, source, dns, port, 53, question),
            frame => PacketCodec.MatchDnsReply(frame, mac, peerMac, source, dns, port, question) is not null);
        var reply = PacketCodec.MatchDnsReply(dnsReply, mac, peerMac, source, dns, port, question)!;
        CheckOwnership();
        return new(true, true, injected, captured, capture.LinkType, capture.ActivationWarning, reply.ResponseCode, reply.Answers, reply.Truncated)
        { Link = new(interfaceId, source, peer, dns, mac, peerMac, CheckOwnership),
          DnsPayload = DnsPayload(dnsReply) };
    }

    // Fast production path: reuses an already-opened NpcapSession on the owned GO interface,
    // verifies ownership via sub-millisecond iphlpapi checks (zero NetworkInterface enumeration),
    // and wakes on its kernel ReadEvent as soon as the phone answers local ARP (~3-15ms).
    public static Task<VerifiedRawLink> VerifyArpFastAsync(NpcapSession capture, Guid interfaceId,
        IPAddress source, IPAddress peer, IPAddress dns, Func<bool> stillOwned, CancellationToken cancellation,
        Action<RawProbeProgress>? observe = null, string? knownOwnMacText = null)
    {
        if (source.AddressFamily != AddressFamily.InterNetwork || peer.AddressFamily != AddressFamily.InterNetwork ||
            dns.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException("The raw P2P link supports IPv4 only.");
        void CheckOwnership()
        {
            cancellation.ThrowIfCancellationRequested();
            if (!stillOwned()) throw new IOException("Authenticated GO ownership ended during the raw link check.");
            if (!FastInterfaceCheck.IsAddressPreferredAndUp(interfaceId, source))
                throw new WifiDirectDisconnectedException("The owned GO interface is down.");
        }
        CheckOwnership();
        byte[] ownMac = TryParseMac(knownOwnMacText) ?? FindInterface(interfaceId, source).GetPhysicalAddress().GetAddressBytes();
        return Task.Run(() =>
        {
            capture.SetFilter("arp");
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            budget.CancelAfter(TimeSpan.FromSeconds(5));
            IntPtr rawHandle = capture.ReadEvent;
            using EventWaitHandle? readWait = rawHandle != IntPtr.Zero && rawHandle != new IntPtr(-1)
                ? new EventWaitHandle(false, EventResetMode.AutoReset)
                {
                    SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(rawHandle, ownsHandle: false)
                }
                : null;
            WaitHandle[] handles = readWait is not null
                ? [readWait, budget.Token.WaitHandle]
                : [budget.Token.WaitHandle];
            byte[] request = PacketCodec.ArpRequest(ownMac, source, peer);
            byte[] rxBuf = new byte[2048];
            int[] retryAtMs = [0, 150, 400, 1000, 2000, 3500];
            int injected = 0, captured = 0;
            var watch = Stopwatch.StartNew();
            var ownershipCheck = Stopwatch.StartNew();
            while (watch.Elapsed < TimeSpan.FromSeconds(5))
            {
                budget.Token.ThrowIfCancellationRequested();
                if (ownershipCheck.ElapsedMilliseconds >= 250) { CheckOwnership(); ownershipCheck.Restart(); }
                if (injected < retryAtMs.Length && watch.ElapsedMilliseconds >= retryAtMs[injected])
                {
                    capture.SendSpan(request);
                    injected++;
                    observe?.Invoke(new("arp-fast-injected", injected, captured));
                }
                for (int i = 0; i < 64; i++)
                {
                    int len = capture.ReadInto(rxBuf);
                    if (len == 0) break;
                    captured++;
                    if (PacketCodec.MatchArpReply(rxBuf.AsSpan(0, len), ownMac, source, peer) is { } peerMac)
                    {
                        observe?.Invoke(new("arp-fast-matched", injected, captured));
                        CheckOwnership();
                        return new VerifiedRawLink(interfaceId, source, peer, dns, ownMac, peerMac, CheckOwnership);
                    }
                }
                WaitHandle.WaitAny(handles, 25);
            }
            observe?.Invoke(new("arp-fast-timeout", injected, captured));
            throw new TimeoutException("No matching local P2P ARP response within the bounded fast link check.");
        }, cancellation);
    }

    private static byte[]? TryParseMac(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string compact = text.Trim().Replace(":", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
        return compact.Length == 12 && compact.All(char.IsAsciiHexDigit) ? Convert.FromHexString(compact) : null;
    }

    private static byte[] DnsPayload(byte[] frame)
    {
        byte[] packet=PacketCodec.ExtractIpv4(frame)??throw new InvalidDataException("Validated DNS frame lost its IPv4 envelope.");
        return packet[((packet[0]&15)*4+8)..];
    }

    private static NetworkInterface FindInterface(Guid id, IPAddress source)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => Guid.TryParse(n.Id, out var value) && value == id);
        if (nic is null || !NativeWlanReadOnly.IsWifiDirectGroupOwner(nic) ||
            !nic.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(source)))
            throw new WifiDirectDisconnectedException("The source is no longer assigned to the specified Wi-Fi Direct adapter.");
        return nic;
    }
}
