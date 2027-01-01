using System.Security.Cryptography;
using System.Text;
using NearbyShare;

namespace CleanShare.LiveProbe;

// Each control transport owns one ephemeral session. Keep the same local RSA
// identity for the BLE and TCP stages, but never reuse their AES keys.
internal sealed class ShareInitiator : IDisposable
{
    private byte[]? key;
    private byte[]? localAddress;
    private byte[] localSummary = [];
    private bool addressConfirmed;
    public byte[] PeerHash { get; private set; } = [];

    public static async Task<ShareInitiator> OpenAsync(RSA identity, byte[] localMac, IReadOnlyList<byte[]> advertisedKeys,
        Func<byte[], CancellationToken, Task> write, Func<CancellationToken, Task<Frame>> read, CancellationToken token)
    {
        if (localMac.Length != 6 || advertisedKeys.Count is < 1 or > 4 || advertisedKeys.Any(k => k.Length != 20))
            throw new InvalidDataException("缺少发现摘要。");

        async Task<IReadOnlyList<Field>> ReceiveAsync()
        {
            var frame = await read(token);
            if (frame is not { Type: 0, Flag: 1 })
                throw new InvalidDataException("握手帧类型或加密阶段不符。");
            return Protocol.Fields(Protocol.Decrypt(frame, null));
        }

        static byte[] FieldValue(IReadOnlyList<Field> fields, uint tag)
        {
            if (fields.Count(f => f.Tag == tag) != 1)
                throw new InvalidDataException($"握手应答字段 {tag} 缺失或重复。");
            return fields.Single(f => f.Tag == tag).Value;
        }

        var summary = Encoding.ASCII.GetBytes(Convert.ToHexString(ShareAdvertisement.DiscoveryPayload(localMac).AsSpan(10)));
        await write(Protocol.Pack(0, 1, [..Protocol.Tlv(1, [4]), ..Protocol.Tlv(3, summary), ..Protocol.Tlv(5, [2])]), token);
        var hello = await ReceiveAsync();
        if (FieldValue(hello, 2) is not [>= 4] || FieldValue(hello, 4).Length is 0 or > 128 || FieldValue(hello, 6) is not [2])
            throw new InvalidDataException("接收端未同意版本和加密方式。");
        await write(Protocol.Pack(0, 1, Protocol.Tlv(11, [4])), token);
        if (!FieldValue(await ReceiveAsync(), 12).Contains((byte)4))
            throw new InvalidDataException("对端不支持分享控制版本 4。");

        await write(Protocol.Pack(0, 1, Protocol.Tlv(9, identity.ExportSubjectPublicKeyInfo())), token);
        var publicKey = FieldValue(await ReceiveAsync(), 10);
        var hash = ShareCrypto.PublicHash(publicKey);
        if (!advertisedKeys.Any(k => CryptographicOperations.FixedTimeEquals(k, hash)))
            throw new CryptographicException("对端公钥与发现摘要不符，停止连接。");

        byte[] challenge = RandomNumberGenerator.GetBytes(16);
        byte[] material = [];
        var session = new ShareInitiator { PeerHash = hash, localSummary = summary };
        try
        {
            await write(Protocol.Pack(0, 1, Protocol.Tlv(13, ShareCrypto.RsaEncrypt(publicKey, challenge))), token);
            material = ShareCrypto.RsaDecrypt(identity, FieldValue(await ReceiveAsync(), 14));
            if (material.Length != 48 || !CryptographicOperations.FixedTimeEquals(material.AsSpan(32), challenge))
                throw new CryptographicException("会话挑战应答不匹配。");
            session.key = material[..32];
            session.localAddress = Encoding.ASCII.GetBytes(string.Join(':', localMac.Select(b => b.ToString("X2"))));
            // The phone completes its challenge without the additional address
            // request sent by the desktop responder. A late request is handled
            // before the first application reply, using the same session key.
            using var grace = CancellationTokenSource.CreateLinkedTokenSource(token);
            grace.CancelAfter(TimeSpan.FromMilliseconds(500));
            Frame? addressFrame;
            try { addressFrame = await read(grace.Token); }
            catch (OperationCanceledException) when (grace.IsCancellationRequested && !token.IsCancellationRequested)
            {
                addressFrame = null;
            }
            if (addressFrame != null) await session.AnswerAddressAsync(addressFrame, write, token);
            token.ThrowIfCancellationRequested();
            return session;
        }
        catch { session.Dispose(); throw; }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
            CryptographicOperations.ZeroMemory(challenge);
        }
    }

    private ShareInitiator() { }

    private async Task AnswerAddressAsync(Frame frame, Func<byte[], CancellationToken, Task> write, CancellationToken token)
    {
        if (key == null || localAddress == null) throw new ObjectDisposedException(nameof(ShareInitiator));
        if (addressConfirmed || frame is not { Type: 0, Flag: 2 })
            throw new InvalidDataException("无线地址协商阶段不符。");
        var fields = Protocol.Fields(Protocol.Decrypt(frame, key));
        if (fields is not [{ Tag: 7, Value: { Length: 17 } mac }] ||
            !System.Text.RegularExpressions.Regex.IsMatch(Encoding.ASCII.GetString(mac),
                @"\A[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\z"))
            throw new InvalidDataException("无线地址应答格式不符。");
        await write(Protocol.Pack(0, 2, Protocol.Tlv(8, localAddress), key), token);
        addressConfirmed = true;
    }

    public async Task<Frame> ReadChannelAsync(Func<byte[], CancellationToken, Task> write,
        Func<CancellationToken, Task<Frame>> read, CancellationToken token)
    {
        var frame = await read(token);
        if (frame.Type != 0) return frame;
        await AnswerAddressAsync(frame, write, token);
        return await read(token);
    }

    public byte[] PackResource(byte[] body) => PackChannel(4, body);

    // A desktop BLE initiator can ask the phone to offer a transport.
    // This carries the same 12 ASCII bytes as field 3 of the local hello.
    public byte[] PackStartP2p() => PackChannel(33, Protocol.Tlv(9, localSummary));

    public byte[] PackChannel(uint type, byte[] body)
    {
        if (type is not (4 or 33)) throw new ArgumentOutOfRangeException(nameof(type));
        return Protocol.Pack(type, 2, body, key ?? throw new ObjectDisposedException(nameof(ShareInitiator)));
    }

    public byte[] UnpackResource(Frame response)
    {
        if (response is not { Type: 4, Flag: 2 }) throw new InvalidDataException("资源应答未使用本会话加密。");
        return UnpackChannel(response);
    }

    public byte[] UnpackChannel(Frame response)
    {
        if (response is not { Type: 4 or 33, Flag: 2 })
            throw new InvalidDataException("无线通道应答未使用本会话加密。");
        return Protocol.Decrypt(response, key ?? throw new ObjectDisposedException(nameof(ShareInitiator)));
    }

    public void Dispose()
    {
        if (key != null) CryptographicOperations.ZeroMemory(key);
        if (localAddress != null) CryptographicOperations.ZeroMemory(localAddress);
        CryptographicOperations.ZeroMemory(localSummary);
        localAddress = null;
        key = null;
    }
}
