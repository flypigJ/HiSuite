using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal sealed class ChannelRefusedException(ChannelResponse response)
    : IOException(response.Acceptance switch
    {
        4 => "接收端的个人热点正在使用无线通道（结果 4）。请在热点空闲后关闭个人热点再试。",
        255 => "接收端正在与其他设备连接（结果 255）。请在连接结束后重试。",
        _ => $"接收端未同意 Wi-Fi Direct，通道 {response.RequestedChannel}，结果 {response.Acceptance}。"
    })
{
    public uint Result { get; } = response.Acceptance;
}

// This endpoint acts as a Wi-Fi Direct group owner even when it is the
// application sender. Only the peer verified over BLE gets the transient
// group configuration. The TCP handshake must prove the same public key.
internal sealed class SenderLink : IDisposable
{
    private readonly ShareHotspot group = new();
    private TcpListener? listener;

    public async Task StartAsync(CancellationToken token)
    {
        // Windows can briefly reactivate the outgoing adapter during teardown.
        // This is still the selected, cancellable send. Never resend a declined offer.
        if (ShareHotspot.InUse) await ShareHotspot.WaitForFreeAsync(5, null, token);
        await group.StartAsync(token);
        listener = new TcpListener(group.Address!, 0);
        listener.Start(1);
    }

    public async Task<TcpClient> ConnectAsync(ShareInitiator session,
        Func<byte[], CancellationToken, Task> write, Func<CancellationToken, Task<Frame>> read,
        CancellationToken token)
    {
        if (listener == null) throw new InvalidOperationException("分享热点尚未就绪。");
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        var config = new P2pConfiguration(endpoint.Address, group.Ssid, group.Mac!, group.Passphrase,
            0, checked((ushort)endpoint.Port), false);
        await RequestOfferAsync(session, config, write, read, token);
        Console.WriteLine("已发送本次 Wi-Fi Direct 连接参数，等待手机接入。");
        var client = await listener.AcceptTcpClientAsync(token);
        listener.Stop();
        client.NoDelay = true;
        Console.WriteLine("收到无线组内的 TCP 连接，正在核对蓝牙会话的对端公钥。");
        return client;
    }

    internal static async Task RequestOfferAsync(ShareInitiator session, P2pConfiguration? config,
        Func<byte[], CancellationToken, Task> write, Func<CancellationToken, Task<Frame>> read,
        CancellationToken token)
    {
        await write(session.PackStartP2p(), token);
        var reply = await session.ReadChannelAsync(write, read, token);
        byte[] body = session.UnpackChannel(reply);
        try
        {
            if (reply.Type == 33)
            {
                var message = Protocol.Fields(body).Single();
                if (message.Tag != (uint)P2pCommand.RequestJoin)
                    throw new NotSupportedException($"对端返回无线命令 {message.Tag}，长度 {message.Value.Length}。");
            }
            else
            {
                var resource = DataNegotiation.ReadResource(body);
                if (resource.Command == 2)
                {
                    var result = DataNegotiation.DecodeResponse(resource.Body);
                    if (result.Acceptance != 1) throw new ChannelRefusedException(result);
                    throw new InvalidDataException("未请求角色选择，却收到了通道选择应答。");
                }
                if (resource.Command != 1) throw new InvalidDataException($"对端返回资源命令 {resource.Command}。");
                var offer = DataNegotiation.DecodeRequest(resource.Body);
                var wifi = offer.Capabilities.SingleOrDefault(x => x.Tag == 3);
                bool allowed = offer.RequestedChannel is 0 or 3 && wifi != null;
                if (allowed) _ = WifiAbility.ReadPublic(wifi!.Value);
                if (config == null || !allowed)
                {
                    var declined = DataNegotiation.EncodeResponse(new(offer.RequestedChannel, 2, []));
                    await write(session.PackResource(DataNegotiation.PackResource(2, declined)), token);
                    if (!allowed) throw new NotSupportedException("手机未提供 Wi-Fi Direct 通道。");
                    Console.WriteLine($"手机发来通道 {offer.RequestedChannel} 请求，无线能力 {wifi!.Value.Length} 字节。诊断模式已结束请求。");
                    return;
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(body); }
        if (config != null) await SendConfigurationAsync(session, config, write, token);
    }

    internal static async Task NegotiateAsync(ShareInitiator session, P2pConfiguration? config,
        Func<byte[], CancellationToken, Task> write, Func<CancellationToken, Task<Frame>> read,
        CancellationToken token)
    {
        // Channel 3 uses a fixed 14-byte device block after the EA fields.
        // Never reuse an existing network address when probing without a group.
        byte[] groupAddress = config == null ? new byte[6] : Convert.FromHexString(config.Mac.Replace(":", ""));
        var capability = new List<byte>();
        foreach (var (tag, value) in new (uint, uint)[] {
            (1, 0), (2, 0), (3, 1), (4, 1), (6, 1), (7, 0), (9, 1), (11, 0), (10, 0) })
        {
            capability.AddRange(Protocol.Ea(tag));
            capability.AddRange(Protocol.Ea(value));
        }
        capability.AddRange(Protocol.Ea(13));
        capability.AddRange([1, .. groupAddress, .. groupAddress, 0x80]);
        var request = DataNegotiation.EncodeRequest(new(3, [new Field(3, capability.ToArray())], [101101]));
        await write(session.PackResource(DataNegotiation.PackResource(1, request)), token);

        var response = await session.ReadChannelAsync(write, read, token);
        byte[] body = session.UnpackChannel(response);
        try
        {
            if (response.Type == 4)
            {
                var resource = DataNegotiation.ReadResource(body);
                if (resource.Command != 2) throw new InvalidDataException("未收到 Wi-Fi Direct 通道选择。");
                var answer = DataNegotiation.DecodeResponse(resource.Body);
                if (answer.RequestedChannel != 3) throw new InvalidDataException("通道应答与发起的请求不符。");
                if (answer.Acceptance != 1) throw new ChannelRefusedException(answer);
                if (answer.Selected is not [{ Tag: 3, Value: [var role, ..] }])
                    throw new InvalidDataException("对端未提供唯一的 Wi-Fi Direct 角色。");
                if (role != 2) throw new NotSupportedException($"接收端未选择加入本机的无线组，角色为 {role}。");
                if (answer.Selected[0].Value.Length != 1) _ = DataNegotiation.DecodeSelection(resource.Body);
            }
            else
            {
                var command = P2pCodec.Decode(body).Command;
                if (command != P2pCommand.RequestJoin)
                    throw new NotSupportedException($"接收端要求其他建链方式（{command}），未更改现有网络。");
            }
        }
        finally { CryptographicOperations.ZeroMemory(body); }

        if (config != null) await SendConfigurationAsync(session, config, write, token);
    }

    private static async Task SendConfigurationAsync(ShareInitiator session, P2pConfiguration config,
        Func<byte[], CancellationToken, Task> write, CancellationToken token)
    {
        byte[] data = P2pCodec.Encode(P2pCommand.SendGcInfo, P2pCodec.Configuration(config));
        try { await write(session.PackChannel(33, data), token); }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    public void Dispose()
    {
        listener?.Stop();
        group.Dispose();
    }
}
