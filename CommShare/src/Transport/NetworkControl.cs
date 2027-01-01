using System.Buffers.Binary;

namespace HwCommShare.Independent;

/// <summary>Passive current-SP12 DCP status decoding on an already authenticated signal channel.
/// These values describe control-plane status, never an established IP interface or Internet access.
/// No reply is required by the decoded notification paths, and this codec creates no messages.</summary>
public static class NetworkControl
{
    public sealed record ControlObservation(int MessageId, bool? ServerAvailable,
        bool? DataSwitchEnabled, bool? DataServiceAvailable)
    {
        public string Kind { get; init; } = "Unknown";
    }

    public static ControlObservation Parse(ReadOnlySpan<byte> message)
    {
        if (message.Length < 24 || message.Length > 65535 ||
            BinaryPrimitives.ReadUInt32LittleEndian(message[12..]) != 3 ||
            BinaryPrimitives.ReadUInt32LittleEndian(message[16..]) != message.Length - 20)
            throw new InvalidDataException("Invalid network-control Message envelope.");
        ReadOnlySpan<byte> payload = message[20..];
        int id = BinaryPrimitives.ReadUInt16LittleEndian(payload[2..]);
        if (id is not (14005 or 14016 or 14017)) return new(id, null, null, null);
        int expected = id == 14005 ? 304 : 268;
        if (payload.Length != expected || BinaryPrimitives.ReadUInt16LittleEndian(payload) != 0)
            throw new InvalidDataException("Invalid network-control notification layout.");
        // No identity is inferred from the opaque DCP slots. Authentication belongs to the caller.
        if (BinaryPrimitives.ReadInt32LittleEndian(payload[4..]) is < 0 or > 7 ||
            BinaryPrimitives.ReadInt32LittleEndian(payload[8..]) is < 0 or > 7)
            throw new InvalidDataException("Invalid network-control modem index.");
        if (id != 14005)
            return new(id, id == 14016, null, null) { Kind = "NetworkAvailabilityChanged" };
        if (BinaryPrimitives.ReadUInt32LittleEndian(payload[268..]) != 32)
            throw new InvalidDataException("Invalid network server-status body length.");
        return new(id, Status(payload, 296), Status(payload, 272), Status(payload, 276))
            { Kind = "NetworkServerStatus" };
    }

    private static bool? Status(ReadOnlySpan<byte> payload, int offset)
    {
        int value = BinaryPrimitives.ReadInt32LittleEndian(payload[offset..]);
        // Native NotifyStatusChange treats negative values as not yet known, and nonzero as true.
        return value < 0 ? null : value != 0;
    }
}
