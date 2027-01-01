using System.Buffers.Binary;
using System.Net;
using HwCommShare.RawIp;

internal static class NatChecks
{
    internal static int Run()
    {
        int count = 0;
        void Check(bool value, string name) { if (!value) throw new Exception("Multi-flow NAT: " + name); count++; }
        var tunnel = IPAddress.Parse("10.203.31.2"); var physical = IPAddress.Parse("192.0.2.1");
        var server = IPAddress.Parse("198.51.100.53"); var otherServer = IPAddress.Parse("203.0.113.9");
        byte[] mac = Convert.FromHexString("021122334455"), peer = Convert.FromHexString("02aabbccddee");
        byte[] Udp(IPAddress from, IPAddress to, ushort source, ushort target, byte marker) =>
            PacketCodec.ExtractIpv4(PacketCodec.UdpFrame(mac, peer, from, to, source, target, new byte[] { marker, 42, 99 }))!;
        ushort SourcePort(byte[] packet) => BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(20));
        ushort DestinationPort(byte[] packet) => BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(22));
        bool ChecksumsValid(byte[] packet)
        {
            byte[] pseudo = new byte[12 + packet.Length - 20];
            packet.AsSpan(12, 8).CopyTo(pseudo); pseudo[9] = packet[9];
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10), (ushort)(packet.Length - 20)); packet.AsSpan(20).CopyTo(pseudo.AsSpan(12));
            return PacketCodec.Checksum(packet.AsSpan(0, 20)) == 0 && PacketCodec.Checksum(pseudo) == 0;
        }
        var clock = new ManualClock(); var leases = new List<Lease>();
        INatPortReservation Reserve(byte protocol) { var lease = new Lease((ushort)(42000 + leases.Count)); leases.Add(lease); return lease; }
        using var nat = new Ipv4NatTable(tunnel, physical, 4, clock, Reserve);
        byte[] a = nat.Outbound(Udp(tunnel, server, 31000, 53, 1)) ?? throw new Exception("First UDP flow rejected");
        byte[] b = nat.Outbound(Udp(tunnel, server, 32000, 53, 2)) ?? throw new Exception("Second UDP flow rejected");
        byte[] c = nat.Outbound(Udp(tunnel, otherServer, 31000, 443, 3)) ?? throw new Exception("Third UDP flow rejected");
        Check(nat.Counters.Active == 3, "three independent endpoint mappings");
        Check(SourcePort(a!) != SourcePort(b!) && SourcePort(a!) != SourcePort(c!), "simultaneous flows have exclusive physical ports");
        Check(a!.AsSpan(12, 4).SequenceEqual(physical.GetAddressBytes()) && a[^3] == 1 && ChecksumsValid(a), "source NAT preserves payload and checksums");
        byte[] again = nat.Outbound(Udp(tunnel, server, 31000, 53, 4))!;
        Check(SourcePort(again) == SourcePort(a) && nat.Counters.Created == 3, "one flow reuses its lease");
        byte[] reverseB = nat.Inbound(Udp(server, physical, 53, SourcePort(b!), 22))!;
        byte[] reverseA = nat.Inbound(Udp(server, physical, 53, SourcePort(a), 11))!;
        Check(DestinationPort(reverseB) == 32000 && reverseB[^3] == 22 && DestinationPort(reverseA) == 31000 && reverseA[^3] == 11,
            "out-of-order replies return to their own applications");
        Check(reverseB.AsSpan(16, 4).SequenceEqual(tunnel.GetAddressBytes()) && ChecksumsValid(reverseB), "reverse NAT restores destination and checksum");
        Check(nat.Inbound(Udp(otherServer, physical, 53, SourcePort(a), 1)) is null, "wrong remote address rejected");
        Check(nat.Inbound(Udp(server, physical, 54, SourcePort(a), 1)) is null, "wrong remote port rejected");
        Check(nat.Outbound(a) is null, "physical output cannot loop into tunnel input");
        byte[] corrupt = Udp(tunnel, server, 31000, 53, 5); corrupt[^1] ^= 1;
        Check(nat.Outbound(corrupt) is null, "corrupt checksum rejected before mapping");
        byte[] fragment = Udp(tunnel, server, 31000, 53, 5); fragment[6] = 0x20;
        FixIp(fragment);
        Check(nat.Outbound(fragment) is null, "fragments explicitly rejected");
        byte[] expiredTtl = Udp(tunnel, server, 31000, 53, 5); expiredTtl[8] = 1; FixIp(expiredTtl);
        Check(nat.Outbound(expiredTtl) is null, "expired hop limit not forwarded");
        byte[] multicast = Udp(tunnel, server, 31000, 53, 5); multicast[16] = 224; multicast[17] = multicast[18] = 0; multicast[19] = 1;
        multicast[26] = multicast[27] = 0; FixIp(multicast);
        Check(nat.Outbound(multicast) is null, "multicast rejected");
        byte[] syn = PacketCodec.ExtractIpv4(PacketCodec.TcpProbeFrame(mac, peer, tunnel, server, 31000, 123, 0, 2))!;
        byte[] mappedSyn = nat.Outbound(syn)!;
        Check(nat.Counters is { OutboundPayloadBytes: 12, InboundPayloadBytes: 6 },
            "only accepted UDP payload counts, not invalid packets or the TCP SYN");
        byte[] ack = syn.ToArray();
        ack[33] = 0x10;
        Ipv4TransportPacket.TranslateInPlace(ack, BinaryPrimitives.ReadUInt32BigEndian(tunnel.GetAddressBytes()), 31000, true);
        Check(nat.Outbound(ack) != null && nat.Counters is { Outbound: 6, OutboundPayloadBytes: 12 },
            "a real TCP acknowledgment counts as a packet but does not trigger an upload");
        byte[] data = [.. ack, 42, 43, 44, 45];
        data[3] = (byte)data.Length;
        Ipv4TransportPacket.TranslateInPlace(data, BinaryPrimitives.ReadUInt32BigEndian(tunnel.GetAddressBytes()), 31000, true);
        Check(nat.Outbound(data) != null && nat.Counters is { OutboundPayloadBytes: 16, InboundPayloadBytes: 6 },
            "an ACK carrying application data triggers only upload");
        Check(mappedSyn is not null && ChecksumsValid(mappedSyn) && nat.Counters.PeakActive == 4, "TCP and UDP share an application port without collision");
        Check(nat.Outbound(Udp(tunnel, server, 33000, 53, 5)) is null && nat.Counters.CapacityDrops == 1, "capacity enforced before allocating sockets");
        byte[] reply = PacketCodec.ExtractIpv4(PacketCodec.TcpProbeFrame(mac, peer, physical, server, SourcePort(mappedSyn!), 124, 99, 0x14))!;
        Check(nat.IsHostReset(reply), "host RST on an owned physical tuple detected");
        Check(!nat.IsHostReset(Udp(physical, server, SourcePort(a), 53, 0)), "ordinary UDP is not a host reset");
        byte[] fin = PacketCodec.ExtractIpv4(PacketCodec.TcpProbeFrame(mac, peer, tunnel, server, 31000, 124, 99, 0x14))!;
        Check(nat.Outbound(fin) is not null, "RST forwarded on established mapping");
        clock.Advance(31); nat.Sweep();
        Check(nat.Counters.Active == 3 && nat.Counters.Quarantined == 1 && !leases[3].Released, "closed TCP mapping removed but port remains quarantined");
        clock.Advance(30); nat.Sweep();
        Check(nat.Counters.Active == 0 && nat.Counters.Quarantined == 4 && leases.All(l => !l.Released), "idle UDP expires without premature port reuse");
        Check(nat.Inbound(Udp(server, physical, 53, SourcePort(a), 1)) is null, "late reply cannot revive expired mapping");
        Check(nat.Outbound(Udp(tunnel, server, 33000, 53, 5)) is null, "quarantine counts toward resource bound");
        clock.Advance(121); nat.Sweep();
        Check(nat.Counters.Quarantined == 0 && leases.All(l => l.Released), "port reservations released after quarantine");
        Check(nat.Outbound(Udp(tunnel, server, 33000, 53, 5)) is not null, "capacity available after reclamation");
        nat.Dispose(); nat.Dispose();
        Check(leases.All(l => l.ReleaseCount == 1) && nat.Counters.Active == 0, "idempotent disposal releases each lease once");
        bool stopped = false;
        try { nat.Inbound(Udp(server, physical, 53, SourcePort(a), 1)); } catch (ObjectDisposedException) { stopped = true; }
        Check(stopped, "stopped generation rejects all late traffic");
        using var next = new Ipv4NatTable(tunnel, physical, 4, clock, Reserve);
        Check(next.Inbound(Udp(server, physical, 53, SourcePort(a), 1)) is null, "new generation starts with no old mappings");
        byte[] noSyn = PacketCodec.ExtractIpv4(PacketCodec.TcpProbeFrame(mac, peer, tunnel, server, 35000, 1, 1, 0x14))!;
        Check(next.Outbound(noSyn) is null && next.Counters.Created == 0, "unowned TCP RST cannot allocate a mapping");
        // Verify zero-allocation in-place NAT + Ethernet frame codec round-trip
        byte[] inPlaceOut = Udp(tunnel, server, 36000, 53, 77);
        Check(next.TryOutboundInPlace(inPlaceOut) && inPlaceOut.AsSpan(12, 4).SequenceEqual(physical.GetAddressBytes()) && ChecksumsValid(inPlaceOut),
            "in-place outbound NAT translates source and updates checksums");
        ushort mappedPort = SourcePort(inPlaceOut);
        byte[] frameBuf = new byte[14 + inPlaceOut.Length];
        int frameLen = PacketCodec.WriteEthernetIpv4(inPlaceOut, mac, peer, frameBuf);
        Check(frameLen == 14 + inPlaceOut.Length && PacketCodec.TryExtractIpv4Span(frameBuf.AsSpan(0, frameLen), out var extracted) && extracted.SequenceEqual(inPlaceOut),
            "span Ethernet IPv4 write and extract round-trip");
        byte[] inPlaceIn = Udp(server, physical, 53, mappedPort, 88);
        Check(next.TryInboundInPlace(inPlaceIn) && inPlaceIn.AsSpan(16, 4).SequenceEqual(tunnel.GetAddressBytes()) && DestinationPort(inPlaceIn) == 36000 && inPlaceIn[^3] == 88 && ChecksumsValid(inPlaceIn),
            "in-place inbound NAT restores tunnel destination, port, and checksums");
        return count;
    }

    private static void FixIp(byte[] packet)
    {
        packet[10] = packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), PacketCodec.Checksum(packet.AsSpan(0, 20)));
    }
    private sealed class ManualClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        internal void Advance(int seconds) => ticks += TimeSpan.FromSeconds(seconds).Ticks;
    }
    private sealed class Lease(ushort port) : INatPortReservation
    {
        public ushort Port => port;
        internal int ReleaseCount;
        internal bool Released => ReleaseCount > 0;
        public void Dispose() => ReleaseCount++;
    }
}
