using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HwCommShare.RawIp;

/// <summary>Owns capture and NAT for one authenticated link. The pump is the only table writer.</summary>
internal sealed class RawIpForwarder : IDisposable
{
    private readonly VerifiedRawLink link;
    private readonly WintunAdapter tunnel;
    private readonly NpcapSession capture;
    private readonly Ipv4NatTable nat;
    private readonly List<byte[]> injectedResets = [];
    private bool disposed;
    internal int HostResetsObserved { get; private set; }
    internal NatCounters Counters => nat.Counters;

    internal RawIpForwarder(VerifiedRawLink link, WintunAdapter tunnel, int capacity = 1024, NpcapSession? existingCapture = null)
    {
        this.link = link; this.tunnel = tunnel;
        link.EnsureOwned();
        string Mac(byte[] bytes) => string.Join(":", bytes.Select(b => b.ToString("x2")));
        string filter = $"ether host {Mac(link.OwnMac)} and ether host {Mac(link.PeerMac)}";
        if (existingCapture is not null)
        {
            existingCapture.SetFilter(filter);
            capture = existingCapture;
        }
        else
        {
            capture = NpcapSession.Open(link.InterfaceId, filter);
        }
        nat = new(tunnel.Address, link.Source, capacity);
    }

    internal Task PumpAsync(CancellationToken cancellation) =>
        Task.Factory.StartNew(() => Pump(cancellation), cancellation, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private void Pump(CancellationToken cancellation)
    {
        using var sent = BorrowEvent(tunnel.ReadEvent);
        using var received = BorrowEvent(capture.ReadEvent);
        WaitHandle[] ready = [sent, received, cancellation.WaitHandle];
        var ownership = Stopwatch.StartNew();
        uint tunnelRouterIp = ComputeTunnelRouterAddress(tunnel.Address);
        var outboundReassembler = new Ipv4FragmentReassembler(maxPayloadBytes: 2740);
        var inboundReassembler = new Ipv4FragmentReassembler(maxPayloadBytes: PacketCodec.MaxEthernetIpv4Payload - 20);
        // Pre-allocated steady-state packet buffers: zero per-packet heap allocations on the hot path.
        byte[] tunBuf = new byte[4096];
        byte[] ethBuf = new byte[4096];
        byte[] rxBuf = new byte[4096];
        byte[] inBuf = new byte[4096];
        byte[] reassembledBuf = new byte[4096];
        byte[] frag1Buf = new byte[PacketCodec.MaxEthernetIpv4Payload];
        byte[] frag2Buf = new byte[PacketCodec.MaxEthernetIpv4Payload];
        byte[] icmpReplyBuf = new byte[1280];
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            if (ownership.ElapsedMilliseconds >= 250) { link.EnsureOwned(); ownership.Restart(); }
            int outgoing = 0, incoming = 0;
            for (; outgoing < 64; outgoing++)
            {
                int len = tunnel.ReadInto(tunBuf); if (len == 0) break;
                Span<byte> packet = tunBuf.AsSpan(0, len);
                int version = packet[0] >> 4;
                if (version == 6)
                {
                    if (IcmpPacketCodec.TryBuildIpv6DestinationUnreachable(packet, icmpReplyBuf, out int v6Len))
                        tunnel.WriteSpan(icmpReplyBuf.AsSpan(0, v6Len));
                    continue;
                }
                if (version != 4) continue;
                if (Ipv4FragmentReassembler.IsFragment(packet))
                {
                    if (!outboundReassembler.TryAccept(packet, reassembledBuf, out int fullLen))
                        continue;
                    packet = reassembledBuf.AsSpan(0, fullLen);
                }
                if (packet.Length > PacketCodec.DefaultTunnelPayloadMtu && (packet[6] & 0x40) != 0)
                {
                    if (IcmpPacketCodec.TryBuildPmtuPacketTooBig(packet, tunnelRouterIp, PacketCodec.DefaultTunnelPayloadMtu, icmpReplyBuf, out int pmtuLen))
                        tunnel.WriteSpan(icmpReplyBuf.AsSpan(0, pmtuLen));
                    continue;
                }
                if (!nat.TryOutboundInPlace(packet)) continue;
                if (nat.IsHostReset(packet))
                {
                    // Capture can miss an outgoing reset. Evict the oldest diagnostic sample.
                    if (injectedResets.Count >= 128) injectedResets.RemoveAt(0);
                    injectedResets.Add(packet.ToArray());
                }
                if (packet.Length > PacketCodec.DefaultTunnelPayloadMtu)
                {
                    if (Ipv4FragmentReassembler.TryFragmentDf0(packet, PacketCodec.DefaultTunnelPayloadMtu, frag1Buf, out int len1, frag2Buf, out int len2))
                    {
                        int f1Len = PacketCodec.WriteEthernetIpv4(frag1Buf.AsSpan(0, len1), link.OwnMac, link.PeerMac, ethBuf);
                        capture.SendSpan(ethBuf.AsSpan(0, f1Len));
                        int f2Len = PacketCodec.WriteEthernetIpv4(frag2Buf.AsSpan(0, len2), link.OwnMac, link.PeerMac, ethBuf);
                        capture.SendSpan(ethBuf.AsSpan(0, f2Len));
                    }
                    continue;
                }
                int frameLen = PacketCodec.WriteEthernetIpv4(packet, link.OwnMac, link.PeerMac, ethBuf);
                capture.SendSpan(ethBuf.AsSpan(0, frameLen));
            }
            for (; incoming < 64; incoming++)
            {
                int len = capture.ReadInto(rxBuf); if (len == 0) break;
                ReadOnlySpan<byte> frame = rxBuf.AsSpan(0, len);
                if (!PacketCodec.TryExtractIpv4Span(frame, out var ipv4)) continue;
                if (frame.Slice(6, 6).SequenceEqual(link.OwnMac))
                {
                    if (nat.IsHostReset(ipv4))
                    {
                        int injected = -1;
                        for (int idx = 0; idx < injectedResets.Count; idx++)
                        {
                            if (injectedResets[idx].AsSpan().SequenceEqual(ipv4)) { injected = idx; break; }
                        }
                        if (injected >= 0) injectedResets.RemoveAt(injected);
                        else HostResetsObserved++;
                    }
                    continue;
                }
                if (!frame[..6].SequenceEqual(link.OwnMac) || !frame.Slice(6, 6).SequenceEqual(link.PeerMac)) continue;
                Span<byte> mutable;
                if (Ipv4FragmentReassembler.IsFragment(ipv4))
                {
                    if (!inboundReassembler.TryAccept(ipv4, reassembledBuf, out int fullLen))
                        continue;
                    mutable = reassembledBuf.AsSpan(0, fullLen);
                }
                else
                {
                    mutable = inBuf.AsSpan(0, ipv4.Length);
                    ipv4.CopyTo(mutable);
                }
                if (nat.TryInboundInPlace(mutable)) tunnel.WriteSpan(mutable);
            }
            nat.Sweep();
            outboundReassembler.Sweep();
            inboundReassembler.Sweep();
            if (outgoing < 64 && incoming < 64) WaitHandle.WaitAny(ready, 250);
        }
    }

    private static uint ComputeTunnelRouterAddress(IPAddress tunnelAddress)
    {
        byte[] bytes = tunnelAddress.GetAddressBytes();
        uint addr = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes);
        // Point-to-point /30 peer address (e.g., 10.203.31.2 -> 10.203.31.1).
        return (addr & ~3u) | 1u;
    }

    private static EventWaitHandle BorrowEvent(IntPtr handle)
    {
        if (handle == IntPtr.Zero || handle == new IntPtr(-1)) throw new IOException("Packet read event unavailable.");
        return new EventWaitHandle(false, EventResetMode.AutoReset) {
            SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, ownsHandle: false)
        };
    }

    /// <summary>For live acceptance only: close and actually try to rebind every reserved physical port.</summary>
    internal bool DisposeAndVerifyPortRelease()
    {
        var ports = nat.ReservedPorts;
        Dispose();
        bool released = nat.Counters.Active == 0 && nat.Counters.Quarantined == 0;
        foreach (var port in ports)
        {
            using var check = new Socket(AddressFamily.InterNetwork, port.Protocol == 6 ? SocketType.Stream : SocketType.Dgram,
                port.Protocol == 6 ? ProtocolType.Tcp : ProtocolType.Udp) { ExclusiveAddressUse = true };
            try { check.Bind(new IPEndPoint(link.Source, port.Port)); }
            catch (SocketException) { released = false; }
        }
        return released;
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        nat.Dispose(); capture.Dispose(); injectedResets.Clear();
    }
}
