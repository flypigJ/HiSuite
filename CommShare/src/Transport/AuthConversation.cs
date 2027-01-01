using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent;

public enum AuthConversationKind { Unknown, DeviceIdentity, HiChain, EncryptedDeviceInfo, CloseAck }

public sealed record AuthConversationPacket(AuthConversationKind Kind, AuthenticationFrame Frame, uint? KeyIndex);

/// <summary>
/// Framing for ordinary client-side BR and P2P/IP auth sessions (no fast/normalized auth).
/// This class performs no authentication, encryption, I/O or success-state decisions.
/// </summary>
public static class AuthConversation
{
    internal static byte[] CreateIdentityPayload(string ownDeviceId,string softBusUuid) => Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
    {
        TECmd = "retAuthInfo",
        TEData = softBusUuid,
        TEDeviceId = ownDeviceId,
        DataBufSize = 65536,
        softbusVersion = 100,
        exchangeIdType = 0,
        AuthModule = 1,
        authVersion = 0,
        isNormalized = false,
        supportInfoCompress = "false"
    }) + "\0");

    public const uint HiChainDataType = 0xFFFF0001;
    public const uint DeviceInfoDataType = 0xFFFF0002;
    public const uint DeviceIdentityDataType = 0xFFFF0003;
    public const uint CloseAckDataType = 0xFFFF0005;
    public const int EncryptedEnvelopeOverhead = 32; // index4 + IV12 + tag16

    // Payload bytes (including any JSON NUL supplied by HiChain) pass through unchanged.
    public static ConnectionFrame CreateHiChain(long authSeq, long connectionSeq, ReadOnlySpan<byte> payload)
        => Wrap(authSeq, connectionSeq, HiChainDataType, 3, 0, payload);

    // Caller supplies EncryptInner-compatible ciphertext, never plaintext JSON here.
    public static ConnectionFrame CreateEncryptedDeviceInfo(long authSeq, long connectionSeq,
        ReadOnlySpan<byte> encryptedPayload, bool compressed = false)
    {
        ValidateEnvelope(encryptedPayload);
        if (BinaryPrimitives.ReadUInt32LittleEndian(encryptedPayload) != unchecked((uint)authSeq))
            throw new InvalidDataException("Device-info key index does not match this ordinary auth session.");
        return Wrap(authSeq, connectionSeq, DeviceInfoDataType, 5, compressed ? 1 : 0, encryptedPayload);
    }

    // Send only after successful decryption and semantic validation of the peer's DeviceInfo.
    public static ConnectionFrame CreateCloseAck(long authSeq, long connectionSeq)
        => Wrap(authSeq, connectionSeq, CloseAckDataType, 0, 0, [0]);

    public static AuthConversationPacket DecodeServerFrame(ConnectionFrame frame, long authSeq)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ValidateClientSequence(authSeq, nameof(authSeq));
        if (frame.Module != SoftBusFrames.DeviceAuthModule || (frame.Sequence & 1) != 1)
            throw new InvalidDataException("Expected a server-side ordinary authentication frame.");
        AuthenticationFrame inner = SoftBusFrames.DecodeAuthentication(frame.Payload);
        if (inner.Sequence != authSeq)
            throw new InvalidDataException("The frame belongs to another authentication session.");
        switch (inner.DataType)
        {
            case DeviceIdentityDataType:
                ValidateHeader(inner, 1, inner.Flag is 0 or 1);
                return new(AuthConversationKind.DeviceIdentity, inner, null);
            case HiChainDataType:
                ValidateHeader(inner, 3, inner.Flag == 0);
                return new(AuthConversationKind.HiChain, inner, null);
            case DeviceInfoDataType:
                ValidateHeader(inner, 5, inner.Flag is 0 or 1);
                ValidateEnvelope(inner.Payload);
                uint index = BinaryPrimitives.ReadUInt32LittleEndian(inner.Payload);
                if (index != unchecked((uint)authSeq))
                    throw new InvalidDataException("Unexpected device-info key index; fast/normalized auth is unsupported.");
                return new(AuthConversationKind.EncryptedDeviceInfo, inner, index);
            case CloseAckDataType:
                ValidateHeader(inner, 0, inner.Flag == 0);
                if (inner.Payload.Length != 1 || inner.Payload[0] != 0)
                    throw new InvalidDataException("Invalid close-ack payload.");
                return new(AuthConversationKind.CloseAck, inner, null);
            default:
                return new(AuthConversationKind.Unknown, inner, null);
        }
    }

    private static ConnectionFrame Wrap(long authSeq, long connectionSeq, uint type, int module,
        int flag, ReadOnlySpan<byte> payload)
    {
        ValidateClientSequence(authSeq, nameof(authSeq));
        ValidateClientSequence(connectionSeq, nameof(connectionSeq));
        if (payload.IsEmpty) throw new ArgumentException("Authentication payload is empty.", nameof(payload));
        if (payload.Length > SoftBusFrames.MaximumPayloadLength - SoftBusFrames.HeaderLength)
            throw new ArgumentOutOfRangeException(nameof(payload));
        return new(SoftBusFrames.DeviceAuthModule, connectionSeq, 3,
            SoftBusFrames.EncodeAuthentication(new(type, module, authSeq, flag, payload.ToArray())));
    }

    private static void ValidateClientSequence(long seq, string name)
    {
        if (seq <= 0 || (seq & 1) != 0)
            throw new ArgumentOutOfRangeException(name, "Use a positive even client sequence.");
    }

    private static void ValidateEnvelope(ReadOnlySpan<byte> data)
    {
        if (data.Length <= EncryptedEnvelopeOverhead)
            throw new InvalidDataException("Encrypted device-info envelope is truncated or empty.");
    }

    private static void ValidateHeader(AuthenticationFrame inner, int module, bool validFlag)
    {
        if (inner.Module != module || !validFlag || inner.Payload.Length == 0)
            throw new InvalidDataException("Unexpected authentication header fields.");
    }
}
