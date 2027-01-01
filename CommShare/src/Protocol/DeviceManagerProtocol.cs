using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent.Protocol;

// OpenHarmony APP_TYPE_AUTH proxy framing. The caller supplies the ConnPkt
// envelope (module 13) and owns transport, timeouts and channel correlation.
// This codec does not authenticate, pair, or obtain any account credentials.
public static class DeviceManagerProtocol
{
    public const int ConnectionModule = 13;
    public const string ResidentSession = "ohos.distributedhardware.devicemanager.resident";
    public const int HeaderLength = 8;
    public const int MaxPayload = 65535;

    public sealed record Packet(byte Type, byte Cipher, short SenderChannelId,
        short ReceiverChannelId, short Reserved, byte[] Payload);

    public static string NewChannelIdentity() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

    public static byte[] CreateHandshake(short localChannelId, string channelIdentity,
        string ownDeviceId, string ownPackageName, int mtu = MaxPayload, string sessionName = ResidentSession)
    {
        if (localChannelId < 0) throw new ArgumentOutOfRangeException(nameof(localChannelId));
        if (channelIdentity.Length != 32) throw new ArgumentException("Channel identity must be 32 characters.", nameof(channelIdentity));
        ArgumentException.ThrowIfNullOrWhiteSpace(ownDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(ownPackageName);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionName);
        if (sessionName.IndexOf('\0') >= 0 || Encoding.UTF8.GetByteCount(sessionName) >= 256)
            throw new ArgumentException("Session name must fit the native 256-byte string field.", nameof(sessionName));
        if (mtu <= 0 || mtu > MaxPayload) throw new ArgumentOutOfRangeException(nameof(mtu));
        var json = new Dictionary<string, object>
        {
            ["TYPE"] = 2, ["IDENTITY"] = channelIdentity, ["DEVICE_ID"] = ownDeviceId,
            ["SRC_BUS_NAME"] = sessionName, ["DST_BUS_NAME"] = sessionName,
            ["API_VERSION"] = 2, ["MTU_SIZE"] = mtu, ["TRANS_CAPABILITY"] = 0,
            ["HAS_PRIORITY"] = true, ["REQUEST_ID"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
            ["PKG_NAME"] = ownPackageName
        };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(json);
        var terminated = new byte[bytes.Length + 1];
        bytes.CopyTo(terminated, 0);
        return Frame(1, 0x10, localChannelId, -1, terminated);
    }

    public static byte[] CreatePlainData(short localChannelId, short remoteChannelId, ReadOnlySpan<byte> json)
    {
        if (localChannelId < 0 || remoteChannelId < 0) throw new ArgumentOutOfRangeException(nameof(localChannelId));
        if (json.Length == 0 || json.Length > MaxPayload) throw new ArgumentOutOfRangeException(nameof(json));
        return Frame(0, 0, localChannelId, remoteChannelId, json);
    }

    public static Packet Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderLength || bytes.Length > HeaderLength + MaxPayload)
            throw new InvalidDataException("Invalid proxy packet size.");
        if ((bytes[0] >> 4) != 1) throw new InvalidDataException("Unsupported proxy version.");
        return new Packet((byte)(bytes[0] & 15), bytes[1],
            BinaryPrimitives.ReadInt16BigEndian(bytes.Slice(2, 2)),
            BinaryPrimitives.ReadInt16BigEndian(bytes.Slice(4, 2)),
            BinaryPrimitives.ReadInt16BigEndian(bytes.Slice(6, 2)), bytes[HeaderLength..].ToArray());
    }

    public static JsonDocument ParsePlainJson(Packet packet)
    {
        if ((packet.Cipher & 1) != 0) throw new InvalidDataException("Encrypted proxy payload requires authentication keys.");
        var length = packet.Payload.Length;
        // Control JSON is NUL terminated. DM application bytes normally are not.
        if (length > 0 && packet.Payload[length - 1] == 0) length--;
        return JsonDocument.Parse(packet.Payload.AsMemory(0, length));
    }

    public static short ValidateHandshakeAck(Packet packet, short localChannelId, string identity)
    {
        if (packet.Type != 2 || packet.ReceiverChannelId != localChannelId || packet.SenderChannelId < 0)
            throw new InvalidDataException("Proxy response is not a matching handshake ACK.");
        using var json = ParsePlainJson(packet);
        var root = json.RootElement;
        if (root.TryGetProperty("ERR_CODE", out var error) || root.TryGetProperty("ERROR_CODE", out error))
            throw new InvalidDataException($"Peer rejected proxy channel: {error.GetRawText()}.");
        if (!root.TryGetProperty("IDENTITY", out var echoed) || echoed.GetString() != identity)
            throw new InvalidDataException("Proxy handshake identity mismatch.");
        return packet.SenderChannelId;
    }

    // First normal PIN negotiation, derived from DM StartNegotiate/CreateNegotiateMessage.
    // The explicit edition is the implemented DM protocol dialect, not phone OS version.
    // No account, privileged token, prior credential or authenticated state is asserted.
    // An ACK/MSG_TYPE90 only establishes reachability/negotiation, never pairing success.
    public static byte[] CreatePinNegotiation(string ownDeviceId, string ownPackageName,
        string ownDisplayName, string protocolEdition)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(ownPackageName);
        ArgumentException.ThrowIfNullOrWhiteSpace(protocolEdition);
        return JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["ITF_VER"] = "1.1", ["MSG_TYPE"] = 80, ["CRYPTOSUPPORT"] = false,
            ["AUTHTYPE"] = 1, ["REPLY"] = -20022, ["LOCALDEVICEID"] = ownDeviceId,
            ["ACCOUNTGROUPID"] = "[]", ["bindLevel"] = 0, ["localAccountId"] = "",
            ["localUserId"] = 0, ["isOnline"] = false, ["authed"] = false,
            ["dmVersion"] = "", ["HOST"] = ownPackageName, ["bundleName"] = ownPackageName,
            ["PEER_BUNDLE_NAME"] = ownPackageName, ["tokenId"] = 0,
            ["IDENTICALACCOUNT"] = false, ["haveCredential"] = false,
            ["hostPkgLabel"] = ownDisplayName, ["edition"] = protocolEdition,
            ["REMOTE_DEVICE_NAME"] = ownDisplayName
        });
    }

    // Conservative gate for this candidate's implemented legacy, non-account PIN path.
    // MSG90 describes the peer's group state. A unilateral group (-20021) is
    // not proof of trust. Only request fresh consent, never accept it as a bind.
    public static bool CanRequestPinConfirmation(JsonElement response, out string reason)
    {
        reason = "Unsupported or incomplete PIN negotiation response.";
        if (!response.TryGetProperty("MSG_TYPE", out var type) || type.GetInt32() != 90 ||
            !response.TryGetProperty("AUTHTYPE", out var auth) || auth.GetInt32() != 1 ||
            !response.TryGetProperty("REPLY", out var reply) || reply.GetInt32() is not (-20022 or -20021) ||
            !response.TryGetProperty("bindLevel", out var level) || level.GetInt32() != 0 ||
            !response.TryGetProperty("CRYPTOSUPPORT", out var crypto) || crypto.GetBoolean() ||
            !response.TryGetProperty("LOCALDEVICEID", out var id) || string.IsNullOrWhiteSpace(id.GetString()))
            return false;
        if (response.TryGetProperty("IDENTICALACCOUNT", out var sameAccount) && sameAccount.GetBoolean())
        {
            reason = "Peer claims an account path; independent candidate requires fresh PIN trust.";
            return false;
        }
        reason = "Fresh PIN confirmation may be requested; authentication is not established.";
        return true;
    }

    public static string NewPinRequestToken() => RandomNumberGenerator.GetInt32(10000000, 90000000).ToString(System.Globalization.CultureInfo.InvariantCulture);

    // Only send after matching MSG90, while retaining the same proxy channel.
    // This displays the phone's normal consent dialog; no PIN is guessed or embedded.
    public static byte[] CreatePinConfirmationRequest(string ownDeviceId, string remoteDeviceId,
        string ownPackageName, string ownDisplayName, string requestToken,
        IReadOnlyList<int> negotiatedBindTypes, string targetPackageName = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(remoteDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(ownPackageName);
        if (requestToken.Length != 8 || !int.TryParse(requestToken, out var token) || token < 10000000 || token >= 90000000)
            throw new ArgumentException("Expected a fresh eight-digit request token.", nameof(requestToken));
        if (negotiatedBindTypes.Count > 1000) throw new ArgumentOutOfRangeException(nameof(negotiatedBindTypes));
        var json = new Dictionary<string, object>
        {
            ["ITF_VER"] = "1.1", ["MSG_TYPE"] = 100, ["SLICE"] = 1, ["INDEX"] = 0, ["THUMSIZE"] = 0,
            ["REQUESTER"] = ownDisplayName, ["DEVICEID"] = remoteDeviceId, ["LOCALDEVICEID"] = ownDeviceId,
            ["LOCALDEVICETYPE"] = 0xA2F, ["DEVICETYPE"] = "", ["AUTHTYPE"] = 1,
            ["TOKEN"] = requestToken, ["VISIBILITY"] = 0, ["TARGET"] = targetPackageName,
            ["HOST"] = ownPackageName, ["IS_SHOW_DIALOG"] = true,
            ["APPOPERATION"] = "", ["CUSTOMDESC"] = "", ["APPNAME"] = ownDisplayName,
            ["APPDESC"] = "", ["bindTypeSize"] = negotiatedBindTypes.Count
        };
        for (var i = 0; i < negotiatedBindTypes.Count; i++)
            json[i.ToString(System.Globalization.CultureInfo.InvariantCulture)] = negotiatedBindTypes[i];
        return JsonSerializer.SerializeToUtf8Bytes(json);
    }

    private static byte[] Frame(byte type, byte cipher, short sender, short receiver, ReadOnlySpan<byte> payload)
    {
        var frame = new byte[HeaderLength + payload.Length];
        frame[0] = (byte)(0x10 | type);
        frame[1] = cipher;
        BinaryPrimitives.WriteInt16BigEndian(frame.AsSpan(2, 2), sender);
        BinaryPrimitives.WriteInt16BigEndian(frame.AsSpan(4, 2), receiver);
        payload.CopyTo(frame.AsSpan(HeaderLength));
        return frame;
    }
}
