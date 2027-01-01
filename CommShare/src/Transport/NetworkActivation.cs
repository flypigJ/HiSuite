using System.Buffers.Binary;

namespace HwCommShare.Independent;

/// <summary>Normal SP12 cellular sharing request/response; this does not create an IP data interface.</summary>
public static class NetworkActivation
{
    public sealed record Response(int Operation, int Result)
    {
        public bool Accepted => Operation == 1 && Result == 0;
    }

    public static byte[] CreateRequest(bool active)
    {
        byte[] message = new byte[296];
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(12), 4);
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(16), 276);
        Span<byte> p = message.AsSpan(20);
        BinaryPrimitives.WriteUInt16LittleEndian(p[2..], 14027);
        BinaryPrimitives.WriteInt32LittleEndian(p[268..], 8);
        p[272] = active ? (byte)1 : (byte)0;
        return message;
    }

    public static Response ParseResponse(ReadOnlySpan<byte> message)
    {
        if (message.Length != 300 || BinaryPrimitives.ReadInt32LittleEndian(message[12..]) != 3 ||
            BinaryPrimitives.ReadInt32LittleEndian(message[16..]) != 280)
            throw new InvalidDataException("Invalid network activation Message envelope.");
        ReadOnlySpan<byte> p = message[20..];
        if (BinaryPrimitives.ReadUInt16LittleEndian(p) != 0 ||
            BinaryPrimitives.ReadUInt16LittleEndian(p[2..]) != 14026 ||
            BinaryPrimitives.ReadInt32LittleEndian(p[268..]) != 12)
            throw new InvalidDataException("Invalid network activation response layout.");
        // Current encoder initializes the unused header to zero; reject unsupported variants.
        foreach (byte value in p[4..268])
            if (value != 0) throw new InvalidDataException("Unsupported network activation response header.");
        return new(BinaryPrimitives.ReadInt32LittleEndian(p[272..]),
            BinaryPrimitives.ReadInt32LittleEndian(p[276..]));
    }
}
