using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal sealed class SenderChannels(NetworkStream transport)
{
    private readonly FrameStream parser = new();
    private readonly Queue<Frame> pending = new();
    private readonly byte[] buffer = new byte[8192];

    internal async Task<Frame> ReadAsync(CancellationToken token)
    {
        while (pending.Count == 0)
        {
            int count = await transport.ReadAsync(buffer, token);
            if (count == 0) throw new EndOfStreamException("控制连接已关闭。");
            foreach (var frame in parser.Feed(buffer.AsSpan(0, count))) pending.Enqueue(frame);
        }
        return pending.Dequeue();
    }

    internal async Task<bool> SendAsync(RSA identity, byte[] mac, byte[] blePeerHash,
        SendBatch batch, CancellationToken token, Action<TransferProgress>? onProgress = null, string sessionTag = "send")
    {
        var local = ((IPEndPoint)transport.Socket.LocalEndPoint!).Address;
        var remote = ((IPEndPoint)transport.Socket.RemoteEndPoint!).Address;
        if (local.IsIPv4MappedToIPv6) local = local.MapToIPv4();
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        if (local.AddressFamily != AddressFamily.InterNetwork || remote.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException("分享通道需要 IPv4。");
        using var opening = CancellationTokenSource.CreateLinkedTokenSource(token);
        opening.CancelAfter(TimeSpan.FromSeconds(30));
        Task WriteAsync(byte[] wire, CancellationToken ct) => transport.WriteAsync(wire, ct).AsTask();
        using var session = await ShareInitiator.OpenAsync(identity, mac, [blePeerHash], WriteAsync, ReadAsync, opening.Token);
        Console.WriteLine("TCP 会话和蓝牙公钥核对通过。");

        uint? channelId = null;
        async Task<NetworkStream> OpenAsync(string service, CancellationToken ct)
        {
            var request = new SocketChannelInfo(3, 1, service, 1);
            await transport.WriteAsync(session.PackResource(SocketResource.EncodeRequest(request)), ct);
            var wire = session.UnpackResource(await session.ReadChannelAsync(WriteAsync, ReadAsync, ct));
            var reply = SocketResource.ReadResponse(wire);
            // A phone assigns one channel ID to both services. The desktop
            // responder echoes 3. Neither form may change the service or protocol.
            var actual = reply.Channel;
            SocketResource.ValidateTcpOptions(actual);
            if (reply.Prefix1 != 0 || reply.Prefix2 is < 1024 or > 65535 ||
                actual.Value1 == 0 || (channelId != null && actual.Value1 != channelId) ||
                actual.Extension is SocketExtension.Legacy ||
                (actual with { Value1 = request.Value1, Extension = null }) != request)
                throw new InvalidDataException($"对端未正确响应 {service}。");
            channelId = actual.Value1;
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                socket.Bind(new IPEndPoint(local, 0));
                await socket.ConnectAsync(remote, (int)reply.Prefix2, ct);
                Console.WriteLine($"已建立 {service} 通道。");
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        }

        await using var control = await OpenAsync("DTCP:Cmd", opening.Token);
        return await batch.RunAsync(control, ct => OpenAsync("DTCP:Data", ct), token, onProgress, sessionTag);
    }
}
