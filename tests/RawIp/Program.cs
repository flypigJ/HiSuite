using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using HwCommShare.RawIp;

if (args.SequenceEqual(new[] { "--inventory" }))
{
    try { Console.WriteLine(JsonSerializer.Serialize(new { installed = true, available = true, devices = NpcapSession.Devices(), networkChanged = false })); return 0; }
    catch (Exception e)
    {
        var root = e.GetBaseException();
        bool installed = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap", "wpcap.dll"));
        Console.WriteLine(JsonSerializer.Serialize(new { installed, available = false, error = root.GetType().Name, detail = root.Message, networkChanged = false }));
        return 3;
    }
}
if (args.Length != 0) throw new ArgumentException("Expected no arguments for offline checks, or --inventory for the installed Npcap inventory.");
int checks = 0;
void Require(bool value, string name) { if (!value) throw new Exception(name); checks++; }
void Reject(Action action, string name)
{
    try { action(); } catch (ArgumentException) { checks++; return; }
    throw new Exception(name);
}
Require(NativeWlanReadOnly.IsWifiDirectGroupOwner("Intel(R) Wi-Fi 7 BE200 320MHz #5", 0x20),
    "A vendor-named interface in Wi-Fi Direct group-owner mode is accepted");
Require(!NativeWlanReadOnly.IsWifiDirectGroupOwner("Intel(R) Wi-Fi 7 BE200 320MHz", 0x04),
    "The physical Wi-Fi station is excluded");
Require(NativeWlanReadOnly.IsWifiDirectGroupOwner("Microsoft Wi-Fi Direct Virtual Adapter #2", null),
    "Legacy Wi-Fi Direct adapters work when the mode query is unavailable");
Require(!NativeWlanReadOnly.IsWifiDirectGroupOwner("Microsoft Wi-Fi Direct Virtual Adapter #2", 0x40),
    "A Wi-Fi Direct client is excluded even with the legacy adapter name");
byte[] own = Convert.FromHexString("021122334455"), peer = Convert.FromHexString("02aabbccddee");
var ownIp = IPAddress.Parse("192.0.2.1"); var peerIp = IPAddress.Parse("192.0.2.2"); var dns = IPAddress.Parse("198.51.100.53");
Require(PacketCodec.Checksum(Convert.FromHexString("0001f203f4f5f6f7")) == 0x220d, "RFC 1071 checksum example");
Require(PacketCodec.Checksum(new byte[] { 1 }) == 0xfeff, "Odd-length checksum");
Require(Marshal.SizeOf<NpcapSession.PacketHeader>() == 16, "Windows pcap header ABI");
Require(Marshal.SizeOf<WintunAdapter.MibIpInterfaceRow>() == 168 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.Family)) == 0 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.InterfaceLuid)) == 8 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.InterfaceIndex)) == 16 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.UseAutomaticMetric)) == 44 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.DadTransmits)) == 56 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.SitePrefixLength)) == 144 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.Metric)) == 148 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.NlMtu)) == 152 &&
    Marshal.OffsetOf<WintunAdapter.MibIpInterfaceRow>(nameof(WintunAdapter.MibIpInterfaceRow.DisableDefaultRoutes)) == 166,
    "Windows x64 MIB_IPINTERFACE_ROW ABI");
Require(Marshal.SizeOf<WintunAdapter.MibUnicastIpAddressRow>() == 80 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.AddressFamily)) == 0 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.Ipv4Address)) == 4 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.InterfaceLuid)) == 32 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.InterfaceIndex)) == 40 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.PrefixOrigin)) == 44 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.SuffixOrigin)) == 48 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.OnLinkPrefixLength)) == 60 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.SkipAsSource)) == 61 &&
    Marshal.OffsetOf<WintunAdapter.MibUnicastIpAddressRow>(nameof(WintunAdapter.MibUnicastIpAddressRow.DadState)) == 64,
    "Windows x64 MIB_UNICASTIPADDRESS_ROW ABI");
Require(Marshal.SizeOf<FastInterfaceCheck.MibIfRow2>() == 1352 &&
    Marshal.OffsetOf<FastInterfaceCheck.MibIfRow2>(nameof(FastInterfaceCheck.MibIfRow2.InterfaceLuid)) == 0 &&
    Marshal.OffsetOf<FastInterfaceCheck.MibIfRow2>(nameof(FastInterfaceCheck.MibIfRow2.InterfaceIndex)) == 8 &&
    Marshal.OffsetOf<FastInterfaceCheck.MibIfRow2>(nameof(FastInterfaceCheck.MibIfRow2.OperStatus)) == 1156,
    "Windows x64 MIB_IF_ROW2 ABI");
Require(Marshal.SizeOf<TunnelRoutes.Row>() == 104 &&
    Marshal.OffsetOf<TunnelRoutes.Row>(nameof(TunnelRoutes.Row.NextHopFamily)) == 44 &&
    Marshal.OffsetOf<TunnelRoutes.Row>(nameof(TunnelRoutes.Row.NextHopAddress)) == 48,
    "Windows x64 MIB_IPFORWARD_ROW2 NextHop ABI");
Require(WintunAdapter.SanitizeAdapterName("测试手机 Alpha 01") == "测试手机 Alpha 01" &&
    WintunAdapter.SanitizeAdapterName("华为\u00B7Mate 70/Pro:1") == "华为 Mate 70Pro1" &&
    WintunAdapter.SanitizeAdapterName("   ", internet: true) == "华为手机" &&
    WintunAdapter.SanitizeAdapterName(null, internet: false) == "CommShare",
    "Wintun adapter name sanitization follows device name");
Require(Convert.ToHexString(PacketCodec.ArpRequest(own, ownIp, peerIp)).Equals(
    "FFFFFFFFFFFF02112233445508060001080006040001021122334455C0000201000000000000C0000202", StringComparison.Ordinal), "ARP request wire fixture");
byte[] arp = Convert.FromHexString("02112233445502aabbccddee0806000108000604000202aabbccddeec0000202021122334455c0000201");
Require(PacketCodec.MatchArpReply(arp, own, ownIp, peerIp)?.SequenceEqual(peer) == true, "ARP reply matches the owned pair");
byte[] Tagged(byte[] frame, ushort tag = 0)
{
    byte[] tagged = new byte[frame.Length + 4];
    frame.AsSpan(0, 12).CopyTo(tagged);
    tagged[12] = 0x81;
    BinaryPrimitives.WriteUInt16BigEndian(tagged.AsSpan(14), tag);
    frame.AsSpan(12).CopyTo(tagged.AsSpan(16));
    return tagged;
}
Require(PacketCodec.MatchArpReply(Tagged(arp), own, ownIp, peerIp)?.SequenceEqual(peer) == true,
    "Real GO regression: accept VLAN-0 priority-tagged ARP reply");
Require(PacketCodec.MatchArpReply(Tagged(arp, 1), own, ownIp, peerIp) is null,
    "A different VLAN cannot satisfy the owned GO ARP probe");
var wrongArp = (byte[])arp.Clone(); wrongArp[6] ^= 2;
Require(PacketCodec.MatchArpReply(wrongArp, own, ownIp, peerIp) is null, "Reject inconsistent ARP Ethernet sender");
Require(PacketCodec.MatchArpReply(arp, own, ownIp, dns) is null, "Reject unrelated ARP peer");
byte[] question = PacketCodec.DnsQuestion("example.com", 0x1234);
Require(Convert.ToHexString(question) == "123401000001000000000000076578616D706C6503636F6D0000010001", "DNS question wire fixture");
Reject(() => PacketCodec.DnsQuestion("example..com", 1), "Reject empty DNS label");
Reject(() => PacketCodec.DnsQuestion(new string('a', 64) + ".com", 1), "Reject overlong DNS label");
Reject(() => PacketCodec.UdpFrame(own, peer, IPAddress.IPv6Loopback, dns, 42000, 53, question), "Reject IPv6 probe");
Reject(() => PacketCodec.UdpFrame(own, peer, ownIp, dns, 0, 53, question), "Reject zero UDP port");
Reject(() => PacketCodec.UdpFrame(own, peer, ownIp, dns, 42000, 53, new byte[1400]), "Reject oversize probe");
byte[] request = PacketCodec.UdpFrame(own, peer, ownIp, dns, 42000, 53, question);
Require(request.Length == 14 + 20 + 8 + question.Length && PacketCodec.Checksum(request.AsSpan(14, 20)) == 0, "Injected IPv4 length and checksum");
Require(BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(34)) == 42000 && BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(36)) == 53,
    "Injected source and DNS destination ports");
// Fixed independent wire fixture, including IPv4 and UDP checksums, one A answer.
byte[] reply = Convert.FromHexString("02112233445502aabbccddee0800450000491234400040113c06c6336435c00002010035a4100035e2ba123481800001000100000000076578616d706c6503636f6d0000010001c00c000100010000003c00045db8d822");
PacketCodec.DnsReply? Match(byte[] bytes) => PacketCodec.MatchDnsReply(bytes, own, peer, ownIp, dns, 42000, question);
Require(Match(reply) is { ResponseCode: 0, Answers: 1, Truncated: false }, "Correlate a real-format DNS response");
Require(Match(Tagged(reply)) is { ResponseCode: 0, Answers: 1, Truncated: false }, "Accept VLAN-0 priority-tagged IPv4 reply");
Require(Match(Tagged(reply, 1)) is null, "Reject IPv4 from a different VLAN");
Require(Match(Tagged(Tagged(reply))) is null, "Reject unimplemented nested VLAN tags");
for (int length = 0; length < reply.Length; length++)
    Require(Match(reply[..length]) is null, "Reject truncated frame " + length);
foreach (int offset in new[] { 0, 6, 12, 14, 16, 20, 23, 26, 30, 34, 36, 38, 40, 42, 46, 54 })
{
    var broken = (byte[])reply.Clone(); broken[offset] ^= 1;
    Require(Match(broken) is null, "Reject unrelated or corrupt frame at " + offset);
}
var udpZero = (byte[])reply.Clone(); udpZero[40] = 0; udpZero[41] = 0;
Require(Match(udpZero) is not null, "IPv4 UDP zero checksum is allowed");
var fragment = (byte[])reply.Clone(); fragment[20] = 0x60; fragment[24] = 0; fragment[25] = 0;
BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(24), PacketCodec.Checksum(fragment.AsSpan(14, 20)));
Require(Match(fragment) is null, "Fragment cannot satisfy the non-fragment probe");
var otherQuestion = (byte[])question.Clone(); otherQuestion[0] ^= 1;
Require(PacketCodec.MatchDnsReply(reply, own, peer, ownIp, dns, 42000, otherQuestion) is null, "Reject stale DNS transaction");
Require(new RawProbeResult(true, true, 2, 2, 1, 0, 0, 1, false).RawTransportGatePassed, "Raw gate requires a correlated positive response");
Require(!new RawProbeResult(true, true, 2, 2, 1, 0, 0, 1, true).RawTransportGatePassed, "Truncated DNS does not pass the gate");
Require(!new RawProbeResult(true, true, 2, 2, 1, 0, 3, 0, false).RawTransportGatePassed, "DNS failure does not pass the gate");
var tunnelIp=IPAddress.Parse("10.203.31.2");
byte[] applicationIp=PacketCodec.ExtractIpv4(PacketCodec.UdpFrame(own,peer,tunnelIp,dns,31000,53,question))!;
var mapping=new ProbeFlowMapping(tunnelIp,ownIp,dns,42000);
Require(mapping.Inbound(PacketCodec.ExtractIpv4(reply)!) is null,"No reply mapping before the application sends");
byte[] translated=mapping.Outbound(applicationIp)??throw new Exception("Controlled outbound NAT rejected a valid packet");
Require(translated.AsSpan(12,4).SequenceEqual(ownIp.GetAddressBytes())&&BinaryPrimitives.ReadUInt16BigEndian(translated.AsSpan(20))==42000,
    "Controlled NAT rewrites physical source and reserved port");
Require(translated.AsSpan(28).SequenceEqual(question),"NAT preserves DNS payload bytes");
byte[] restored=mapping.Inbound(PacketCodec.ExtractIpv4(reply)!)??throw new Exception("Controlled inbound NAT rejected its own reply");
byte[] restoredFrame=PacketCodec.EthernetIpv4(restored,peer,own);
Require(PacketCodec.MatchDnsReply(restoredFrame,own,peer,tunnelIp,dns,31000,question) is not null,
    "NAT reverses destination and port with valid IPv4 and UDP checksums");
Require(mapping.Outbound(translated) is null,"A physical-source packet cannot be captured again as a tunnel packet");
byte[] otherFlow=PacketCodec.ExtractIpv4(PacketCodec.UdpFrame(own,peer,tunnelIp,dns,32000,53,question))!;
Require(mapping.Outbound(otherFlow) is null,"The proof mapping does not silently become a general NAT");
var corruptMappingPacket=(byte[])applicationIp.Clone();corruptMappingPacket[^1]^=1;
Require(mapping.Outbound(corruptMappingPacket) is null,"NAT rejects an invalid UDP checksum");
Require(PacketCodec.ExtractIpv4(Tagged(reply))!.SequenceEqual(PacketCodec.ExtractIpv4(reply)!),"VLAN normalization preserves original IPv4 bytes");
byte[] syn=PacketCodec.TcpProbeFrame(own,peer,ownIp,dns,42000,0x01020304,0,2);
Require(PacketCodec.MatchTcpTuple(syn,ownIp,dns,42000,443) is {Sequence:0x01020304,Acknowledgment:0,Flags:2,ChecksumValid:true},
    "Raw TCP SYN wire tuple and checksums");
Require(PacketCodec.MatchTcpTuple(Tagged(syn),ownIp,dns,42000,443) is {ChecksumValid:true},"TCP tuple accepts a VLAN-0 capture");
Require(PacketCodec.MatchTcpTuple(syn,dns,ownIp,443,42000) is null,"TCP observation distinguishes direction");
byte[] reset=PacketCodec.TcpProbeFrame(own,peer,ownIp,dns,42000,0x01020305,0x98765432,0x14);
Require(PacketCodec.MatchTcpTuple(reset,ownIp,dns,42000,443) is {Flags:0x14,ChecksumValid:true},"Cleanup RST carries valid checksums");
var brokenTcp=(byte[])syn.Clone();brokenTcp[^1]^=1;
Require(PacketCodec.MatchTcpTuple(brokenTcp,ownIp,dns,42000,443) is {ChecksumValid:false},"TCP checksum failure is visible");
Reject(()=>PacketCodec.TcpProbeFrame(own,peer,ownIp,dns,42000,1,0,0x10),"Only bounded TCP probe operations are allowed");
var tcpMapping=new ProbeFlowMapping(tunnelIp,ownIp,dns,42000,ProbeProtocol.TcpTls);
byte[] applicationSyn=PacketCodec.ExtractIpv4(PacketCodec.TcpProbeFrame(own,peer,tunnelIp,dns,31000,0x10203040,0,2))!;
byte[] mappedSyn=tcpMapping.Outbound(applicationSyn)??throw new Exception("TCP mapping rejected SYN");
Require(PacketCodec.MatchTcpTuple(PacketCodec.EthernetIpv4(mappedSyn,own,peer),ownIp,dns,42000,443) is {ChecksumValid:true,Sequence:0x10203040},
    "TCP mapping preserves sequence and recomputes pseudo-header checksum");
Require(tcpMapping.Outbound(applicationIp) is null,"UDP cannot enter the TCP proof mapping");
int natChecks = NatChecks.Run();
var wlan = Guid.NewGuid();
var wired = Guid.NewGuid();
var candidates = new Dictionary<Guid, bool> { [wlan] = true };
Require(InternetSelection.RestrictedWifi(candidates, id => id == wlan) &&
    !InternetSelection.RestrictedWifi(candidates, id => id == wired) &&
    !InternetSelection.RestrictedWifi(new() { [wired] = false }, _ => true) &&
    !InternetSelection.RestrictedWifi(new() { [wired] = false, [wlan] = true }, _ => true),
    "Only an explicitly restricted, sole WLAN default can override stale Internet status");
var policy = new InternetSelection();
Require(InternetSelection.Classify([], []) == AlternativeInternet.None, "No usable alternative default");
Require(InternetSelection.Classify(candidates, new() { [wired] = 0x40 }) == AlternativeInternet.Unknown,
    "Internet on another interface cannot validate WLAN");
Require(InternetSelection.Classify(candidates, new() { [wlan] = 0x400 }) == AlternativeInternet.Unknown,
    "IPv6 Internet alone cannot validate an IPv4 default");
var limited = InternetSelection.Classify(candidates, new() { [wlan] = 0x20 });
var online = InternetSelection.Classify(candidates, new() { [wlan] = 0x40 });
Require(online == AlternativeInternet.Online && policy.DefaultMetric(online, 0) is null, "Healthy WLAN takes over");
Require(limited == AlternativeInternet.LimitedWifi && policy.DefaultMetric(limited, 1) == 256 &&
    policy.DefaultMetric(limited, 2) == 256 && policy.DefaultMetric(limited, 3) == 256 &&
    policy.DefaultMetric(limited, 4001) == 0, "Sustained limited WLAN promotes phone, not a burst of notifications");
Require(policy.DefaultMetric(online, 4100) == 0 && policy.DefaultMetric(limited, 4400) == 0 &&
    policy.DefaultMetric(online, 5100) == 0 && policy.DefaultMetric(online, 7100) is null,
    "A brief recovery cannot steal the phone route");
Require(policy.DefaultMetric(limited, 7200) == 256 && policy.DefaultMetric(AlternativeInternet.None, 7250) == 256,
    "Disconnected AP permits phone default immediately");
Require(policy.DefaultMetric(limited, 8000) == 256 && policy.DefaultMetric(limited, 12000) == 0 &&
    policy.DefaultMetric(AlternativeInternet.Unknown, 12001) == 256, "A new unclassified route cancels promotion");
candidates[wired] = false;
Require(InternetSelection.Classify(candidates, new() { [wlan] = 0x20 }) == AlternativeInternet.Unknown,
    "Unclassified second default keeps Windows priority");
Require(InternetSelection.Classify(candidates, new() { [wlan] = 0x20, [wired] = 0x40 }) == AlternativeInternet.Unknown,
    "A VPN that may depend on the phone must not withdraw its underlying route");
Require(policy.DefaultMetric(AlternativeInternet.Online, 13000, RoutePreference.Phone, wifiConnected: true) == 0 && policy.Reason == "manual-phone",
    "Manual phone preference overrides healthy Wi-Fi immediately");
Require(policy.DefaultMetric(AlternativeInternet.LimitedWifi, 14000, RoutePreference.Wifi, wifiConnected: true) is null && policy.Reason == "manual-wifi",
    "Manual Wi-Fi preference withdraws phone route while Wi-Fi is connected");
Require(policy.DefaultMetric(AlternativeInternet.None, 15000, RoutePreference.Wifi, wifiConnected: false) == 256 && policy.Reason == "no-default",
    "Manual Wi-Fi preference falls back to phone when Wi-Fi disconnects");
Require(policy.DefaultMetric(AlternativeInternet.Online, 16000, RoutePreference.Auto, wifiConnected: true) is null && policy.Reason == "wifi-online",
    "Restoring auto preference returns to automatic Wi-Fi selection");
Require(policy.DefaultMetric(limited, 17000) == 256 && policy.DefaultMetric(limited, 22000, RoutePreference.Wifi) is null &&
    policy.DefaultMetric(limited, 23000) == 256 && policy.DefaultMetric(limited, 27000) == 0,
    "Manual selection breaks the automatic observation window");
Require(InternetSelection.IsLocalProxyTun((System.Net.NetworkInformation.NetworkInterfaceType)53, "Meta", "Meta Tunnel", [IPAddress.Parse("198.18.0.1")]),
    "Clash Meta Fake-IP TUN is recognized as local proxy shim");
Require(InternetSelection.IsLocalProxyTun((System.Net.NetworkInformation.NetworkInterfaceType)53, "sing-tun", "sing-box Tunnel", [IPAddress.Parse("172.19.0.1")]),
    "sing-box TUN is recognized as local proxy shim");
Require(!InternetSelection.IsLocalProxyTun((System.Net.NetworkInformation.NetworkInterfaceType)53, "Tailscale", "Tailscale Tunnel", [IPAddress.Parse("100.77.149.100")]),
    "Tailscale VPN is not classified as a local proxy shim");
Require(!InternetSelection.IsLocalProxyTun(System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, "Ethernet", "Realtek PCIe", [IPAddress.Parse("192.168.1.10")]),
    "Physical Ethernet is not classified as a local proxy shim");
uint probeDest = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse("13.107.4.52").GetAddressBytes());
var proxySet = new HashSet<uint> { 64 };
Require(TunnelRoutes.SelectBestPrefixAndMetric(probeDest, [(64u, 0u, (byte)0, 0ul), (7u, 0u, (byte)0, 40ul)], proxySet) == 7u,
    "Proxy TUN look-through resolves underlying WLAN when Wi-Fi is online");
Require(TunnelRoutes.SelectBestPrefixAndMetric(probeDest, [(64u, 0u, (byte)0, 0ul), (7u, 0u, (byte)0, 40ul), (66u, 0u, (byte)0, 1ul)], proxySet) == 66u,
    "Proxy TUN look-through resolves promoted phone tunnel when Wi-Fi is limited");
Require(TunnelRoutes.SelectBestPrefixAndMetric(probeDest, [(64u, 0u, (byte)0, 0ul), (66u, 0u, (byte)0, 257ul)], proxySet) == 66u,
    "Proxy TUN look-through resolves phone tunnel when Wi-Fi is disconnected");
// Verify 1460-byte inbound IPv4 packet is accepted (<= 1500) and outbound TCP SYN MSS is clamped to 1360.
byte[] synWithMss = new byte[44];
synWithMss[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(2), 44);
synWithMss[6] = 0x40; synWithMss[8] = 64; synWithMss[9] = 6;
tunnelIp.GetAddressBytes().CopyTo(synWithMss, 12);
dns.GetAddressBytes().CopyTo(synWithMss, 16);
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(10), PacketCodec.Checksum(synWithMss.AsSpan(0, 20)));
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(20), 41000);
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(22), 443);
synWithMss[32] = 0x60; // 24-byte TCP header (20 + 4 MSS option)
synWithMss[33] = 0x02; // SYN
synWithMss[40] = 2; synWithMss[41] = 4;
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(42), 1460);
byte[] synPseudo = new byte[12 + 24];
synWithMss.AsSpan(12, 8).CopyTo(synPseudo); synPseudo[9] = 6;
BinaryPrimitives.WriteUInt16BigEndian(synPseudo.AsSpan(10), 24);
synWithMss.AsSpan(20, 24).CopyTo(synPseudo.AsSpan(12));
BinaryPrimitives.WriteUInt16BigEndian(synWithMss.AsSpan(36), PacketCodec.Checksum(synPseudo));
Require(Ipv4TransportPacket.TryRead(synWithMss, out _), "Valid outbound TCP SYN with 1460 MSS accepted");
Ipv4TransportPacket.TranslateInPlace(synWithMss, BinaryPrimitives.ReadUInt32BigEndian(ownIp.GetAddressBytes()), 42000, outbound: true);
Require(BinaryPrimitives.ReadUInt16BigEndian(synWithMss.AsSpan(42)) == 1360 && Ipv4TransportPacket.TryRead(synWithMss, out _),
    "Outbound TCP SYN MSS clamped to 1360 with valid checksum");
byte[] largeUdp = new byte[1460];
largeUdp[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(largeUdp.AsSpan(2), 1460);
largeUdp[8] = 64; largeUdp[9] = 17;
dns.GetAddressBytes().CopyTo(largeUdp, 12);
ownIp.GetAddressBytes().CopyTo(largeUdp, 16);
BinaryPrimitives.WriteUInt16BigEndian(largeUdp.AsSpan(10), PacketCodec.Checksum(largeUdp.AsSpan(0, 20)));
BinaryPrimitives.WriteUInt16BigEndian(largeUdp.AsSpan(20), 443);
BinaryPrimitives.WriteUInt16BigEndian(largeUdp.AsSpan(22), 42000);
BinaryPrimitives.WriteUInt16BigEndian(largeUdp.AsSpan(24), 1440);
Require(Ipv4TransportPacket.TryRead(largeUdp, out _), "1460-byte inbound IPv4 packet accepted within 1500 Ethernet MTU");
byte[] largeEthBuf = new byte[1600];
int largeEthLen = PacketCodec.WriteEthernetIpv4(largeUdp, own, peer, largeEthBuf);
Require(largeEthLen == 14 + 1460, "WriteEthernetIpv4 supports up to 1500-byte IPv4 payload");

// Verify inbound TCP SYN+ACK MSS clamping to 1360 with valid checksum.
byte[] synAckWithMss = new byte[44];
synAckWithMss[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(2), 44);
synAckWithMss[6] = 0x40; synAckWithMss[8] = 64; synAckWithMss[9] = 6;
dns.GetAddressBytes().CopyTo(synAckWithMss, 12);
ownIp.GetAddressBytes().CopyTo(synAckWithMss, 16);
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(10), PacketCodec.Checksum(synAckWithMss.AsSpan(0, 20)));
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(20), 443);
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(22), 42000);
synAckWithMss[32] = 0x60;
synAckWithMss[33] = 0x12; // SYN+ACK
synAckWithMss[40] = 2; synAckWithMss[41] = 4;
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(42), 1460);
byte[] synAckPseudo = new byte[12 + 24];
synAckWithMss.AsSpan(12, 8).CopyTo(synAckPseudo); synAckPseudo[9] = 6;
BinaryPrimitives.WriteUInt16BigEndian(synAckPseudo.AsSpan(10), 24);
synAckWithMss.AsSpan(20, 24).CopyTo(synAckPseudo.AsSpan(12));
BinaryPrimitives.WriteUInt16BigEndian(synAckWithMss.AsSpan(36), PacketCodec.Checksum(synAckPseudo));
Require(Ipv4TransportPacket.TryRead(synAckWithMss, out _), "Valid inbound TCP SYN+ACK with 1460 MSS accepted");
Ipv4TransportPacket.TranslateInPlace(synAckWithMss, BinaryPrimitives.ReadUInt32BigEndian(tunnelIp.GetAddressBytes()), 41000, outbound: false);
Require(BinaryPrimitives.ReadUInt16BigEndian(synAckWithMss.AsSpan(42)) == 1360 && Ipv4TransportPacket.TryRead(synAckWithMss, out _),
    "Inbound TCP SYN+ACK MSS clamped to 1360 with valid checksum");

// Verify ICMPv4 Echo NAT round-trip + 60s expiry + inbound ICMPv4 Error inner-flow translation.
byte[] BuildIcmpEcho(IPAddress src, IPAddress dst, byte type, ushort id, ushort seq, ReadOnlySpan<byte> data)
{
    byte[] pkt = new byte[28 + data.Length];
    pkt[0] = 0x45;
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2), (ushort)pkt.Length);
    pkt[8] = 64; pkt[9] = 1;
    src.GetAddressBytes().CopyTo(pkt, 12);
    dst.GetAddressBytes().CopyTo(pkt, 16);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(10), PacketCodec.Checksum(pkt.AsSpan(0, 20)));
    pkt[20] = type; pkt[21] = 0;
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24), id);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(26), seq);
    data.CopyTo(pkt.AsSpan(28));
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22), PacketCodec.Checksum(pkt.AsSpan(20)));
    return pkt;
}
var icmpClock = new TestClock();
using var icmpNat = new Ipv4NatTable(tunnelIp, ownIp, 4, icmpClock, _ => new DummyLease(43001));
byte[] echoReq = BuildIcmpEcho(tunnelIp, dns, 8, 0x1234, 1, "ping!"u8);
byte[] echoOut = icmpNat.Outbound(echoReq) ?? throw new Exception("ICMP Echo Request rejected");
Require(IcmpPacketCodec.TryReadEcho(echoOut, out var echoOutTuple) &&
    echoOut.AsSpan(12, 4).SequenceEqual(ownIp.GetAddressBytes()) &&
    echoOutTuple.Identifier != 0,
    "ICMP Echo Request NAT translates source and identifier with valid checksums");
byte[] echoReply = BuildIcmpEcho(dns, ownIp, 0, echoOutTuple.Identifier, 1, "ping!"u8);
byte[] echoIn = icmpNat.Inbound(echoReply) ?? throw new Exception("ICMP Echo Reply rejected");
Require(IcmpPacketCodec.TryReadEcho(echoIn, out var echoInTuple) &&
    echoIn.AsSpan(16, 4).SequenceEqual(tunnelIp.GetAddressBytes()) &&
    echoInTuple.Identifier == 0x1234 &&
    echoIn.AsSpan(28).SequenceEqual("ping!"u8),
    "ICMP Echo Reply NAT restores tunnel destination and original identifier");
icmpClock.AdvanceSeconds(61);
icmpNat.Sweep();
Require(icmpNat.Inbound(BuildIcmpEcho(dns, ownIp, 0, echoOutTuple.Identifier, 2, "late"u8)) is null,
    "ICMP Echo mapping expires after 60s");

// Inbound ICMPv4 Error (Type 3 Code 4) inner UDP flow translation.
byte[] mappedUdpOut = icmpNat.Outbound(applicationIp) ?? throw new Exception("UDP flow rejected");
ushort mappedUdpPort = BinaryPrimitives.ReadUInt16BigEndian(mappedUdpOut.AsSpan(20));
byte[] icmpErr = new byte[20 + 8 + 28];
icmpErr[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(icmpErr.AsSpan(2), (ushort)icmpErr.Length);
icmpErr[8] = 64; icmpErr[9] = 1;
peerIp.GetAddressBytes().CopyTo(icmpErr, 12);
ownIp.GetAddressBytes().CopyTo(icmpErr, 16);
BinaryPrimitives.WriteUInt16BigEndian(icmpErr.AsSpan(10), PacketCodec.Checksum(icmpErr.AsSpan(0, 20)));
icmpErr[20] = 3; icmpErr[21] = 4;
BinaryPrimitives.WriteUInt16BigEndian(icmpErr.AsSpan(26), 1380);
mappedUdpOut.AsSpan(0, 28).CopyTo(icmpErr.AsSpan(28));
BinaryPrimitives.WriteUInt16BigEndian(icmpErr.AsSpan(22), PacketCodec.Checksum(icmpErr.AsSpan(20)));
byte[] errTranslated = icmpNat.Inbound(icmpErr) ?? throw new Exception("Inbound ICMPv4 Error rejected");
Require(IcmpPacketCodec.TryReadError(errTranslated, out var errInfo) &&
    errTranslated.AsSpan(16, 4).SequenceEqual(tunnelIp.GetAddressBytes()) &&
    errTranslated.AsSpan(40, 4).SequenceEqual(tunnelIp.GetAddressBytes()) &&
    errInfo.InnerSourcePortOrId == 31000 &&
    PacketCodec.Checksum(errTranslated.AsSpan(28, 20)) == 0,
    "Inbound ICMPv4 Error rewrites outer destination, inner source IP/port, and checksums");

// RFC 1191 outbound >1400 DF=1 -> ICMPv4 Type 3 Code 4 (MTU=1400).
byte[] bigDf1 = new byte[1460];
bigDf1[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(bigDf1.AsSpan(2), 1460);
bigDf1[6] = 0x40; bigDf1[8] = 64; bigDf1[9] = 17;
tunnelIp.GetAddressBytes().CopyTo(bigDf1, 12);
dns.GetAddressBytes().CopyTo(bigDf1, 16);
BinaryPrimitives.WriteUInt16BigEndian(bigDf1.AsSpan(10), PacketCodec.Checksum(bigDf1.AsSpan(0, 20)));
byte[] pmtuBuf = new byte[128];
uint gwIp = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse("10.203.31.1").GetAddressBytes());
Require(IcmpPacketCodec.TryBuildPmtuPacketTooBig(bigDf1, gwIp, 1400, pmtuBuf, out int pmtuLen) &&
    pmtuLen == 56 &&
    pmtuBuf[20] == 3 && pmtuBuf[21] == 4 &&
    BinaryPrimitives.ReadUInt16BigEndian(pmtuBuf.AsSpan(26)) == 1400 &&
    PacketCodec.Checksum(pmtuBuf.AsSpan(0, 20)) == 0 &&
    PacketCodec.Checksum(pmtuBuf.AsSpan(20, pmtuLen - 20)) == 0,
    "RFC 1191 PMTU Type 3 Code 4 (MTU=1400) generated for >1400B DF=1 outbound packet");

// Outbound >1400 DF=0 -> 2 valid <=1400B fragments + inbound reassembly + overlap rejection.
byte[] bigDf0 = new byte[1460];
bigDf0[0] = 0x45;
BinaryPrimitives.WriteUInt16BigEndian(bigDf0.AsSpan(2), 1460);
BinaryPrimitives.WriteUInt16BigEndian(bigDf0.AsSpan(4), 0x4321);
bigDf0[6] = 0x00; bigDf0[8] = 64; bigDf0[9] = 17;
ownIp.GetAddressBytes().CopyTo(bigDf0, 12);
dns.GetAddressBytes().CopyTo(bigDf0, 16);
BinaryPrimitives.WriteUInt16BigEndian(bigDf0.AsSpan(10), PacketCodec.Checksum(bigDf0.AsSpan(0, 20)));
for (int i = 20; i < bigDf0.Length; i++) bigDf0[i] = (byte)(i & 0xFF);
byte[] f1 = new byte[1500], f2 = new byte[1500], reassembled = new byte[2048];
Require(Ipv4FragmentReassembler.TryFragmentDf0(bigDf0, 1400, f1, out int f1Len, f2, out int f2Len) &&
    f1Len == 1396 && f2Len == 84 &&
    Ipv4FragmentReassembler.IsFragment(f1.AsSpan(0, f1Len)) &&
    Ipv4FragmentReassembler.IsFragment(f2.AsSpan(0, f2Len)),
    "DF=0 1460B packet splits into two <=1400B IPv4 fragments");
var reassembler = new Ipv4FragmentReassembler(clock: icmpClock);
Require(!reassembler.TryAccept(f2.AsSpan(0, f2Len), reassembled, out _), "Out-of-order second fragment buffered");
Require(reassembler.TryAccept(f1.AsSpan(0, f1Len), reassembled, out int reassembledLen) &&
    reassembledLen == bigDf0.Length &&
    reassembled.AsSpan(0, reassembledLen).SequenceEqual(bigDf0),
    "Fragment reassembler reconstructs original IPv4 packet across out-of-order delivery");
// Overlap rejection: feed f1 then an overlapping second fragment starting at offset 80.
Require(!reassembler.TryAccept(f1.AsSpan(0, f1Len), reassembled, out _), "Initial fragment stored for overlap test");
byte[] overlap = f1[..100].ToArray();
BinaryPrimitives.WriteUInt16BigEndian(overlap.AsSpan(2), 100);
BinaryPrimitives.WriteUInt16BigEndian(overlap.AsSpan(6), 10); // offset 80 bytes -> overlaps [0, 1376)
overlap[10] = overlap[11] = 0;
BinaryPrimitives.WriteUInt16BigEndian(overlap.AsSpan(10), PacketCodec.Checksum(overlap.AsSpan(0, 20)));
Require(!reassembler.TryAccept(overlap, reassembled, out _) && reassembler.ActiveFlows == 0,
    "Overlapping IPv4 fragment discards assembly flow immediately");

// RFC 4443 IPv6 fast-reject (unicast -> Type 1 Code 0; multicast -> silent drop).
byte[] v6Unicast = new byte[48];
v6Unicast[0] = 0x60;
BinaryPrimitives.WriteUInt16BigEndian(v6Unicast.AsSpan(4), 8);
v6Unicast[6] = 17; v6Unicast[7] = 64;
v6Unicast[8] = 0x20; v6Unicast[9] = 0x01; v6Unicast[23] = 2; // src 2001::2
v6Unicast[24] = 0x26; v6Unicast[25] = 0x06; v6Unicast[39] = 1; // dst 2606::1
byte[] v6Reply = new byte[1280];
Require(IcmpPacketCodec.TryBuildIpv6DestinationUnreachable(v6Unicast, v6Reply, out int v6ReplyLen) &&
    v6ReplyLen == 40 + 8 + 48 &&
    v6Reply[6] == 58 && v6Reply[40] == 1 && v6Reply[41] == 0 &&
    IcmpPacketCodec.Icmpv6Checksum(v6Reply.AsSpan(8, 16), v6Reply.AsSpan(24, 16), v6Reply.AsSpan(40, v6ReplyLen - 40)) == 0,
    "Unicast IPv6 synthesizes valid RFC 4443 ICMPv6 Type 1 Code 0 reply");
byte[] v6Multicast = (byte[])v6Unicast.Clone();
v6Multicast[24] = 0xFF; v6Multicast[25] = 0x02; v6Multicast[39] = 2; // ff02::2
Require(!IcmpPacketCodec.TryBuildIpv6DestinationUnreachable(v6Multicast, v6Reply, out _),
    "Multicast IPv6 Router Solicitation silently dropped");

Console.WriteLine(JsonSerializer.Serialize(new { passed = true, assertions = checks + natChecks, multiFlowAssertions = natChecks, nativeLibraryLoaded = false, networkChanged = false, liveRawRoundTripProven = false }));
return 0;

file sealed class TestClock : TimeProvider
{
    private long ticks;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => ticks;
    internal void AdvanceSeconds(int seconds) => ticks += TimeSpan.FromSeconds(seconds).Ticks;
}

file sealed class DummyLease(ushort port) : INatPortReservation
{
    public ushort Port => port;
    public void Dispose() { }
}
