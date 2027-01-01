using System.Net;
using System.Net.Sockets;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal static class ReceiverLinkChecks
{
    private sealed class Group(Action release) : IDisposable
    {
        public void Dispose() => release();
    }

    internal static async Task RunAsync(CancellationToken token)
    {
        var peer = new ReceiverLink.Peer("phone", new byte[20]);
        var other = new ReceiverLink.Peer("tablet", new byte[20]);
        int created = 0, disposed = 0;
        bool busy = true;
        var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<(IDisposable, P2pConfiguration)?> Open(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (busy) return Task.FromResult<(IDisposable, P2pConfiguration)?>(null);
            created++;
            return Task.FromResult<(IDisposable, P2pConfiguration)?>((new Group(() => disposed++),
                new P2pConfiguration(IPAddress.Loopback, "test", "02:00:00:00:00:01", "", 0, 0, false)));
        }
        async Task Serve(TcpClient client, IPAddress local, ReceiverLink.Peer incoming, CancellationToken ct)
        {
            if (!ReferenceEquals(incoming, peer) || !IPAddress.IsLoopback(local)) return;
            await client.GetStream().WriteAsync(new byte[] { 1 }, ct);
        }

        await using (var channel = new ReceiverLink(Serve, active =>
        {
            if (!active && disposed == 1) closed.TrySetResult();
        }, (_, _) => { }, token, Open))
        {
            if (created != 0 || await channel.TryOpenAsync(peer) != null || created != 0)
                throw new InvalidDataException("待机或其他服务占用时不能建立直连。");
            busy = false;
            var config = await channel.TryOpenAsync(peer) ?? throw new IOException("未建立测试监听。");
            if (await channel.TryOpenAsync(peer) != config || await channel.TryOpenAsync(other) != null || created != 1)
                throw new InvalidDataException("同一批次只允许同一部手机使用该通道。");
            using var client = new TcpClient();
            await client.ConnectAsync(config.Address, config.Port, token);
            var ack = new byte[1];
            await client.GetStream().ReadExactlyAsync(ack, token);
            await closed.Task.WaitAsync(token);
            if (ack[0] != 1 || disposed != 1 || await channel.TryOpenAsync(other) == null)
                throw new InvalidDataException("完成后未能释放并准备下一批接收。");
        }
        if (created != 2 || disposed != 2) throw new InvalidDataException("退出时未释放等待接入的通道。");
        Console.WriteLine("[PASS] 直连按需启动、忙时避让、接收方隔离、连续两批及取消回收");
    }
}
