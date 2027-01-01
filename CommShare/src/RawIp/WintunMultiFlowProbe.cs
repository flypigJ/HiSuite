using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.RawIp;

public sealed record MultiFlowProbeResult(int DnsApplicationsVerified, int HttpsApplicationsVerified,
    bool AllApplicationSourcesAreTunnel, NatCounters Nat, int HostResetsObserved,
    bool PumpCancellationObserved, bool AllReservationsReleased, bool OwnedAdapterRemoved, uint TunnelInterfaceIndex)
{
    public bool ControlledMultiFlowPathPassed => DnsApplicationsVerified == 4 && HttpsApplicationsVerified == 4 &&
        AllApplicationSourcesAreTunnel && Nat.PeakActive >= 8 && Nat.Inbound > 0 && HostResetsObserved == 0 &&
        PumpCancellationObserved && AllReservationsReleased && OwnedAdapterRemoved;
    public bool FullCommunicationSharingReady => false;
    public bool DefaultRouteChanged => false;
    public bool OtherInterfaceDnsChanged => false;
    public int TransportSocketSends => 0;
}

/// <summary>Eight ordinary concurrent sockets, one NAT table and a pair of controlled /32 routes.</summary>
public static class WintunMultiFlowProbe
{
    public static async Task<MultiFlowProbeResult> RunAsync(VerifiedRawLink link, IPAddress destination, string host,
        string dll, CancellationToken cancellation, Action<object>? observe = null)
    {
        link.EnsureOwned();
        WintunAdapter? tun = null;
        RawIpForwarder? forwarder = null;
        Task? pump = null, applications = null;
        bool removed = false, stopped = false, released = false;
        int hostResets = 0;
        uint index = 0;
        bool[] sources = new bool[8];
        int dnsCompleted = 0, httpsCompleted = 0;
        NatCounters counters = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(40));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
        try
        {
            tun = WintunAdapter.CreateTemporary(dll, new[] { link.Dns, destination });
            index = tun.InterfaceIndex;
            observe?.Invoke(new { kind = "WintunMultiFlowConfigured", interfaceIndex = index,
                controlledRouteCount = new[] { link.Dns, destination }.Distinct().Count(), defaultRouteChanged = false });
            while (!tun.IsReady()) { link.EnsureOwned(); await Task.Delay(100, budget.Token); }
            forwarder = new(link, tun, capacity: 64);
            async Task Dns(int app)
            {
                using var client = new UdpClient(AddressFamily.InterNetwork);
                client.Connect(link.Dns, 53);
                sources[app] = ((IPEndPoint)client.Client.LocalEndPoint!).Address.Equals(tun.Address);
                if (!sources[app]) throw new IOException("Concurrent DNS application selected another interface.");
                byte[] question = PacketCodec.DnsQuestion(host, (ushort)RandomNumberGenerator.GetInt32(65536));
                await client.SendAsync(question, budget.Token);
                var reply = await client.ReceiveAsync(budget.Token);
                byte[] body = reply.Buffer;
                if (body.Length < question.Length || !body.AsSpan(0, 2).SequenceEqual(question.AsSpan(0, 2)) ||
                    (body[2] & 0xfa) != 0x80 || (body[3] & 15) != 0 || BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(6)) == 0 ||
                    !body.AsSpan(12, question.Length - 12).SequenceEqual(question.AsSpan(12)))
                    throw new IOException("Concurrent DNS response did not match its application.");
                Interlocked.Increment(ref dnsCompleted);
            }
            async Task Https(int app)
            {
                using var client = new TcpClient(AddressFamily.InterNetwork);
                await client.ConnectAsync(destination, 443, budget.Token);
                sources[app] = ((IPEndPoint)client.Client.LocalEndPoint!).Address.Equals(tun.Address);
                if (!sources[app]) throw new IOException("Concurrent HTTPS application selected another interface.");
                using var tls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, budget.Token);
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: HWCommShare-MultiFlowCheck\r\n\r\n"), budget.Token);
                byte[] reply = new byte[4096]; int size = 0;
                while (size < reply.Length)
                {
                    int count = await tls.ReadAsync(reply.AsMemory(size), budget.Token); if (count == 0) break;
                    size += count;
                    if (Encoding.ASCII.GetString(reply, 0, size).Contains("\r\n", StringComparison.Ordinal)) break;
                }
                string[] first = Encoding.ASCII.GetString(reply, 0, size).Split("\r\n", StringSplitOptions.None)[0].Split(' ');
                if (first.Length < 2 || !first[0].StartsWith("HTTP/", StringComparison.Ordinal) ||
                    !int.TryParse(first[1], out int status) || status is < 200 or > 399)
                    throw new IOException("Concurrent HTTPS application did not receive a successful response.");
                Interlocked.Increment(ref httpsCompleted);
            }
            // Launch all applications before the first drain so eight flows coexist in the table.
            applications = Task.WhenAll(Enumerable.Range(0, 4).Select(Dns).Concat(Enumerable.Range(4, 4).Select(Https)));
            pump = forwarder.PumpAsync(stop.Token);
            var first = await Task.WhenAny(applications, pump);
            await first;
            await applications;
            // Drain ordinary TCP close packets while reservations are still held, then exercise cancellation.
            await Task.Delay(250, budget.Token);
        }
        finally
        {
            stop.Cancel(); budget.Cancel();
            Exception? pumpError = null;
            if (pump is not null)
            {
                try { await pump; }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { stopped = true; }
                catch (Exception error) { pumpError = error; }
            }
            if (applications is not null) { try { await applications; } catch { } }
            if (forwarder is not null)
            {
                counters = forwarder.Counters; hostResets = forwarder.HostResetsObserved;
                released = forwarder.DisposeAndVerifyPortRelease();
            }
            if (tun is not null)
            {
                tun.Dispose();
                for (int i = 0; i < 30 && tun.StillPresent(); i++) await Task.Delay(100);
                removed = !tun.StillPresent();
            }
            observe?.Invoke(new { kind = "WintunMultiFlowCleanup", removed, released, stopped, hostResets,
                dnsCompleted, httpsCompleted, nat = counters, interfaceIndex = index });
            if (tun is not null && !removed) throw new IOException("The temporary multi-flow adapter remained after cleanup.");
            if (pumpError is not null) throw new IOException("Multi-flow pump failed.", pumpError);
        }
        return new(dnsCompleted, httpsCompleted, sources.All(v => v), counters, hostResets, stopped, released, removed, index);
    }
}
