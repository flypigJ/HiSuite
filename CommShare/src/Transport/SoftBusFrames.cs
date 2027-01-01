using System.Buffers.Binary;

namespace HwCommShare.Independent;

public sealed record ConnectionFrame(int Module, long Sequence, int Flag, byte[] Payload);
public sealed record AuthenticationFrame(uint DataType, int Module, long Sequence, int Flag, byte[] Payload);

/// <summary>Wire framing from OpenHarmony communication_dsoftbus. It establishes no authentication itself.</summary>
public static class SoftBusFrames
{
    public const uint Magic = 0xBABEFACE;
    public const int HeaderLength = 24;
    public const int DeviceAuthModule = 14;
    public const int MaximumPayloadLength = 1024 * 1024;
    public static readonly Guid ServiceId = new("8ce255c0-200a-11e0-ac64-0800200c9a66");

    public static byte[] Encode(ConnectionFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ArgumentNullException.ThrowIfNull(frame.Payload);
        ValidateLength(frame.Payload.Length);
        byte[] packet = new byte[checked(HeaderLength + frame.Payload.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(packet, Magic);
        WriteFields(packet, frame.Module, frame.Sequence, frame.Flag, frame.Payload);
        return packet;
    }

    public static int ReadConnectionLength(ReadOnlySpan<byte> header)
    {
        if (header.Length != HeaderLength)
            throw new InvalidDataException("A connection header must contain exactly 24 bytes.");
        if (BinaryPrimitives.ReadUInt32LittleEndian(header) != Magic)
            throw new InvalidDataException("The connection frame magic is invalid.");
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header[20..]);
        if (length > MaximumPayloadLength)
            throw new InvalidDataException("The connection payload exceeds the diagnostic limit.");
        return (int)length;
    }

    public static ConnectionFrame DecodeConnection(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < HeaderLength)
            throw new InvalidDataException("The connection header is truncated.");
        int length = ReadConnectionLength(packet[..HeaderLength]);
        if (packet.Length - HeaderLength != length)
            throw new InvalidDataException("The connection payload length does not match its header.");
        return new ConnectionFrame(BinaryPrimitives.ReadInt32LittleEndian(packet[4..]),
            BinaryPrimitives.ReadInt64LittleEndian(packet[8..]),
            BinaryPrimitives.ReadInt32LittleEndian(packet[16..]), packet[HeaderLength..].ToArray());
    }

    public static byte[] EncodeAuthentication(AuthenticationFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ArgumentNullException.ThrowIfNull(frame.Payload);
        ValidateLength(frame.Payload.Length);
        byte[] packet = new byte[checked(HeaderLength + frame.Payload.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(packet, frame.DataType);
        WriteFields(packet, frame.Module, frame.Sequence, frame.Flag, frame.Payload);
        return packet;
    }

    public static AuthenticationFrame DecodeAuthentication(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < HeaderLength)
            throw new InvalidDataException("The authentication header is truncated.");
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(packet[20..]);
        if (length > MaximumPayloadLength || packet.Length - HeaderLength != length)
            throw new InvalidDataException("The authentication payload length is invalid.");
        return new AuthenticationFrame(BinaryPrimitives.ReadUInt32LittleEndian(packet),
            BinaryPrimitives.ReadInt32LittleEndian(packet[4..]),
            BinaryPrimitives.ReadInt64LittleEndian(packet[8..]),
            BinaryPrimitives.ReadInt32LittleEndian(packet[16..]), packet[HeaderLength..].ToArray());
    }

    private static void WriteFields(Span<byte> packet, int module, long sequence, int flag, ReadOnlySpan<byte> payload)
    {
        BinaryPrimitives.WriteInt32LittleEndian(packet[4..], module);
        BinaryPrimitives.WriteInt64LittleEndian(packet[8..], sequence);
        BinaryPrimitives.WriteInt32LittleEndian(packet[16..], flag);
        BinaryPrimitives.WriteUInt32LittleEndian(packet[20..], (uint)payload.Length);
        payload.CopyTo(packet[HeaderLength..]);
    }

    private static void ValidateLength(int length)
    {
        if (length > MaximumPayloadLength)
            throw new ArgumentOutOfRangeException(nameof(length), "The payload exceeds the diagnostic limit.");
    }
}
