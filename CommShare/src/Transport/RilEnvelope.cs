using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>Current SP12 type-0 RIL initialization envelope, bound to an authenticated SoftBus peer.</summary>
public static class RilEnvelope
{
    public const int OuterHeaderLength = 272;
    public const int IdentitySlotLength = 128;
    public const int InnerIdentityPrefixLength = 256;
    public const int InitializationBodyOffset = OuterHeaderLength + InnerIdentityPrefixLength;
    public sealed record Initialization(short MessageId, int DestinationModemId, int SourceModemId, byte[] Body);

    public static short ReadMessageId(ReadOnlySpan<byte> message)
    {
        if (message.Length < 24 || message.Length > 65535 ||
            BinaryPrimitives.ReadUInt32LittleEndian(message[12..]) != 7 ||
            BinaryPrimitives.ReadUInt32LittleEndian(message[16..]) != message.Length - 20)
            throw new InvalidDataException("Invalid RIL Message envelope.");
        return BinaryPrimitives.ReadInt16LittleEndian(message[22..]);
    }

    public static Initialization ParseInitialization(ReadOnlySpan<byte> message,
        string expectedLocalDeviceId, string expectedPeerDeviceId, int expectedPeerModemId)
    {
        ValidateContext(expectedLocalDeviceId, expectedPeerDeviceId, expectedPeerModemId);
        short id = ReadMessageId(message);
        int expectedBodyLength = BodyLength(id);
        if (message.Length != 20 + InitializationBodyOffset + expectedBodyLength)
            throw new InvalidDataException("Invalid RIL initialization length.");
        ReadOnlySpan<byte> p = message[20..];
        if (BinaryPrimitives.ReadUInt16LittleEndian(p) != 0)
            throw new NotSupportedException("Unsupported RIL initialization message type.");
        if (BinaryPrimitives.ReadUInt32LittleEndian(p[268..]) != p.Length - OuterHeaderLength)
            throw new InvalidDataException("Invalid RIL inner length.");
        int destination = BinaryPrimitives.ReadInt32LittleEndian(p[4..]);
        int source = BinaryPrimitives.ReadInt32LittleEndian(p[8..]);
        if (destination != 0 || source != expectedPeerModemId)
            throw new InvalidDataException("RIL modem binding mismatch.");
        CheckSlot(p.Slice(12, IdentitySlotLength), expectedLocalDeviceId);
        CheckSlot(p.Slice(140, IdentitySlotLength), expectedPeerDeviceId);
        CheckSlot(p.Slice(272, IdentitySlotLength), expectedLocalDeviceId);
        CheckSlot(p.Slice(400, IdentitySlotLength), expectedPeerDeviceId);
        return new(id, destination, source, p[InitializationBodyOffset..].ToArray());
    }

    public static byte[] CreateInitialization(short id, ReadOnlySpan<byte> body,
        string ownDeviceId, string peerDeviceId, int peerModemId)
    {
        ValidateContext(ownDeviceId, peerDeviceId, peerModemId);
        if (body.Length != BodyLength(id)) throw new ArgumentException("Invalid RIL initialization body size.");
        byte[] message = new byte[20 + InitializationBodyOffset + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(12), 7);
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(16), message.Length - 20);
        Span<byte> p = message.AsSpan(20);
        // Normal sender layout: destination modem/identity, then source modem/identity.
        BinaryPrimitives.WriteInt16LittleEndian(p[2..], id);
        BinaryPrimitives.WriteInt32LittleEndian(p[4..], peerModemId);
        BinaryPrimitives.WriteInt32LittleEndian(p[8..], 0);
        WriteSlot(p.Slice(12, IdentitySlotLength), peerDeviceId);
        WriteSlot(p.Slice(140, IdentitySlotLength), ownDeviceId);
        BinaryPrimitives.WriteInt32LittleEndian(p[268..], InnerIdentityPrefixLength + body.Length);
        WriteSlot(p.Slice(272, IdentitySlotLength), peerDeviceId);
        WriteSlot(p.Slice(400, IdentitySlotLength), ownDeviceId);
        body.CopyTo(p[InitializationBodyOffset..]);
        return message;
    }

    public static void ValidateContext(string ownId, string peerId, int peerModemId)
    {
        ValidateIdentity(ownId); ValidateIdentity(peerId);
        if (ownId == peerId) throw new ArgumentException("Local and peer device identities must differ.");
        if (peerModemId is < 0 or > 7) throw new ArgumentOutOfRangeException(nameof(peerModemId));
    }

    private static int BodyLength(short id) => id switch
    {
        14023 => 1,
        4 => 72,
        _ => throw new NotSupportedException("Unsupported RIL initialization identifier.")
    };

    private static void ValidateIdentity(string id)
    {
        if (id is null || id.Length != 64 || !id.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Expected a validated 64-byte hexadecimal device identity.");
    }

    private static void WriteSlot(Span<byte> slot, string value)
    {
        slot.Clear(); Encoding.ASCII.GetBytes(value, slot);
    }

    private static void CheckSlot(ReadOnlySpan<byte> slot, string expected)
    {
        Span<byte> canonical = stackalloc byte[IdentitySlotLength];
        WriteSlot(canonical, expected);
        if (!CryptographicOperations.FixedTimeEquals(slot, canonical))
            throw new InvalidDataException("RIL identity binding or padding mismatch.");
    }
}
