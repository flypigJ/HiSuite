using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace HwCommShare.Independent.Protocol;

public enum ProxyControlDisposition
{
    NotControl,
    KeepaliveReply,
    KeepaliveAcknowledged,
    Reset,
    Invalid
}

public sealed record ProxyControlResult(ProxyControlDisposition Disposition, byte[]? Response, string? Detail = null);

/// <summary>Plaintext APP_TYPE_AUTH control for an already matched proxy channel.</summary>
public static class ProxyControl
{
    // Low nibble of wire byte 0. The high nibble contains version 1.
    public const byte ResetType = 3;
    public const byte KeepaliveType = 4;
    public const byte KeepaliveAckType = 5;

    public static ProxyControlResult Handle(DeviceManagerProtocol.Packet packet, short localChannelId,
        short remoteChannelId, string channelIdentity)
    {
        if (packet.Type != ResetType && packet.Type != KeepaliveType && packet.Type != KeepaliveAckType)
            return new(ProxyControlDisposition.NotControl, null);
        if (localChannelId < 0 || remoteChannelId < 0 || packet.ReceiverChannelId != localChannelId ||
            packet.SenderChannelId != remoteChannelId)
            return new(ProxyControlDisposition.Invalid, null, "Proxy control channel IDs do not match.");
        if (packet.Cipher != 0)
            return new(ProxyControlDisposition.Invalid, null, "This helper requires plaintext auth-channel control.");
        if (channelIdentity is null || channelIdentity.Length != 32 || channelIdentity.IndexOf('\0') >= 0)
            return new(ProxyControlDisposition.Invalid, null, "Expected the established channel identity.");
        try
        {
            using JsonDocument json = DeviceManagerProtocol.ParsePlainJson(packet);
            JsonElement root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("IDENTITY", out JsonElement identity) ||
                identity.ValueKind != JsonValueKind.String || identity.GetString() != channelIdentity)
                return new(ProxyControlDisposition.Invalid, null, "Proxy control identity does not match.");
            int identityCount = 0;
            foreach (JsonProperty property in root.EnumerateObject())
                if (property.NameEquals("IDENTITY")) identityCount++;
            if (identityCount != 1)
                return new(ProxyControlDisposition.Invalid, null, "Proxy control has duplicate identity fields.");
            return packet.Type switch
            {
                KeepaliveType => new(ProxyControlDisposition.KeepaliveReply,
                    Create(KeepaliveAckType, localChannelId, remoteChannelId, channelIdentity)),
                KeepaliveAckType => new(ProxyControlDisposition.KeepaliveAcknowledged, null),
                _ => new(ProxyControlDisposition.Reset, null)
            };
        }
        catch (JsonException)
        {
            return new(ProxyControlDisposition.Invalid, null, "Proxy control JSON is invalid.");
        }
        catch (InvalidDataException)
        {
            return new(ProxyControlDisposition.Invalid, null, "Proxy control payload is invalid.");
        }
    }

    public static byte[] CreateKeepalive(short localChannelId, short remoteChannelId, string channelIdentity)
        => Create(KeepaliveType, localChannelId, remoteChannelId, channelIdentity);

    public static byte[] CreateReset(short localChannelId, short remoteChannelId, string channelIdentity)
        => Create(ResetType, localChannelId, remoteChannelId, channelIdentity);

    private static byte[] Create(byte type, short localChannelId, short remoteChannelId, string channelIdentity)
    {
        if (channelIdentity is null || channelIdentity.Length != 32 || channelIdentity.IndexOf('\0') >= 0)
            throw new ArgumentException("Expected the established 32-character channel identity.", nameof(channelIdentity));
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string> { ["IDENTITY"] = channelIdentity });
        byte[] terminated = new byte[json.Length + 1];
        json.CopyTo(terminated, 0);
        byte[] frame = DeviceManagerProtocol.CreatePlainData(localChannelId, remoteChannelId, terminated);
        frame[0] = (byte)(0x10 | type);
        return frame;
    }
}
