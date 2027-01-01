using System.Buffers.Binary;
using System.Text;

namespace CleanShare.Nearby;

/// <summary>
/// Wire value type codes for recursive Nearby TLV nodes.
/// </summary>
public enum TlvValueKind : byte
{
    Int64 = 1,
    Int32 = 2,
    Int16 = 3,
    Bytes = 4,
    Container = 5,
}

/// <summary>
/// Standard Nearby negotiation and session bootstrap TLV tags (0x0301..0x1501).
/// </summary>
public enum NearbyTlvTag : ushort
{
    DeviceIdSummary = 0x0301,
    ChannelCapability = 0x0305,
    ControlPort = 0x0306,
    DataPort = 0x0307,
    LinkRole = 0x0F00,
    LinkEndpointHost = 0x0F04,
    FrequencyChannel = 0x0F05,
    TransportProtocolVer = 0x0F06,
    SessionTokenShort = 0x0F07,
    AuthNonce = 0x1100,
    AuthDigest = 0x1101,
    WrappedCredentialMeta = 0x1300,
    PeerSalt = 0x1301,
    EncryptedHotspotBlob = 0x1302,
    MacTag = 0x1303,
    SessionKey = 0x1500,
    SessionIv = 0x1501,
}

/// <summary>
/// Immutable typed node in a recursive Nearby TLV parameter tree.
/// </summary>
public sealed class TlvNode
{
    private readonly byte[] _rawValue;
    private readonly IReadOnlyList<TlvNode> _children;

    public ushort Tag { get; }
    public TlvValueKind Kind { get; }

    private TlvNode(ushort tag, TlvValueKind kind, byte[] rawValue, IReadOnlyList<TlvNode> children)
    {
        Tag = tag;
        Kind = kind;
        _rawValue = rawValue;
        _children = children;
    }

    public static TlvNode FromInt64(ushort tag, long value)
    {
        byte[] buf = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(buf, value);
        return new TlvNode(tag, TlvValueKind.Int64, buf, []);
    }

    public static TlvNode FromInt64(NearbyTlvTag tag, long value) => FromInt64((ushort)tag, value);

    public static TlvNode FromInt32(ushort tag, int value)
    {
        byte[] buf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(buf, value);
        return new TlvNode(tag, TlvValueKind.Int32, buf, []);
    }

    public static TlvNode FromInt32(NearbyTlvTag tag, int value) => FromInt32((ushort)tag, value);

    public static TlvNode FromInt16(ushort tag, short value)
    {
        byte[] buf = new byte[2];
        BinaryPrimitives.WriteInt16BigEndian(buf, value);
        return new TlvNode(tag, TlvValueKind.Int16, buf, []);
    }

    public static TlvNode FromInt16(NearbyTlvTag tag, short value) => FromInt16((ushort)tag, value);

    public static TlvNode FromBytes(ushort tag, ReadOnlySpan<byte> value)
    {
        if (value.Length > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "TLV byte value cannot exceed 65535 bytes.");
        }

        return new TlvNode(tag, TlvValueKind.Bytes, value.ToArray(), []);
    }

    public static TlvNode FromBytes(NearbyTlvTag tag, ReadOnlySpan<byte> value) => FromBytes((ushort)tag, value);

    public static TlvNode FromUtf8(ushort tag, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        return FromBytes(tag, utf8);
    }

    public static TlvNode FromUtf8(NearbyTlvTag tag, string text) => FromUtf8((ushort)tag, text);

    public static TlvNode FromContainer(ushort tag, IEnumerable<TlvNode> children)
    {
        ArgumentNullException.ThrowIfNull(children);
        List<TlvNode> list = [.. children];
        byte[] encodedChildren = TlvCodec.EncodeSequence(list);
        if (encodedChildren.Length > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(children), "Encoded child TLV sequence exceeds 65535 bytes.");
        }

        return new TlvNode(tag, TlvValueKind.Container, encodedChildren, list);
    }

    public static TlvNode FromContainer(NearbyTlvTag tag, IEnumerable<TlvNode> children) => FromContainer((ushort)tag, children);

    public int ValueByteLength => _rawValue.Length;
    public ReadOnlyMemory<byte> RawValueBytes => _rawValue;

    public long AsInt64()
    {
        EnsureKind(TlvValueKind.Int64);
        return BinaryPrimitives.ReadInt64BigEndian(_rawValue);
    }

    public int AsInt32()
    {
        EnsureKind(TlvValueKind.Int32);
        return BinaryPrimitives.ReadInt32BigEndian(_rawValue);
    }

    public short AsInt16()
    {
        EnsureKind(TlvValueKind.Int16);
        return BinaryPrimitives.ReadInt16BigEndian(_rawValue);
    }

    public byte[] AsBytes()
    {
        EnsureKind(TlvValueKind.Bytes);
        return _rawValue.ToArray();
    }

    public string AsUtf8()
    {
        EnsureKind(TlvValueKind.Bytes);
        return Encoding.UTF8.GetString(_rawValue);
    }

    public IReadOnlyList<TlvNode> AsChildren()
    {
        EnsureKind(TlvValueKind.Container);
        return _children;
    }

    public TlvNode? FindFirst(ushort tag)
    {
        if (Tag == tag)
        {
            return this;
        }

        if (Kind == TlvValueKind.Container)
        {
            foreach (TlvNode child in _children)
            {
                TlvNode? found = child.FindFirst(tag);
                if (found is not null)
                {
                    return found;
                }
            }
        }

        return null;
    }

    public TlvNode? FindFirst(NearbyTlvTag tag) => FindFirst((ushort)tag);

    public void ValidateStandardConstraints()
    {
        switch ((NearbyTlvTag)Tag)
        {
            case NearbyTlvTag.DeviceIdSummary:
            case NearbyTlvTag.LinkEndpointHost:
                RequireKindAndMaxLength(TlvValueKind.Bytes, 64);
                break;

            case NearbyTlvTag.ChannelCapability:
            case NearbyTlvTag.ControlPort:
            case NearbyTlvTag.DataPort:
            case NearbyTlvTag.LinkRole:
            case NearbyTlvTag.FrequencyChannel:
            case NearbyTlvTag.TransportProtocolVer:
            case NearbyTlvTag.WrappedCredentialMeta:
                RequireKindAndExactLength(TlvValueKind.Int32, 4);
                if ((NearbyTlvTag)Tag == NearbyTlvTag.LinkRole)
                {
                    int role = AsInt32();
                    if (role is not (1 or 2))
                    {
                        throw new InvalidDataException($"Invalid LinkRole value {role}; expected 1 (Server) or 2 (Client).");
                    }
                }
                break;

            case NearbyTlvTag.SessionTokenShort:
            case NearbyTlvTag.AuthNonce:
                RequireKindAndExactLength(TlvValueKind.Bytes, 8);
                break;

            case NearbyTlvTag.AuthDigest:
            case NearbyTlvTag.PeerSalt:
            case NearbyTlvTag.MacTag:
                RequireKindAndExactLength(TlvValueKind.Bytes, 32);
                break;

            case NearbyTlvTag.EncryptedHotspotBlob:
                EnsureKind(TlvValueKind.Bytes);
                break;

            case NearbyTlvTag.SessionKey:
            case NearbyTlvTag.SessionIv:
                RequireKindAndExactLength(TlvValueKind.Bytes, 16);
                break;
        }

        if (Kind == TlvValueKind.Container)
        {
            foreach (TlvNode child in _children)
            {
                child.ValidateStandardConstraints();
            }
        }
    }

    private void EnsureKind(TlvValueKind expected)
    {
        if (Kind != expected)
        {
            throw new InvalidOperationException(
                $"TLV tag 0x{Tag:X4} has ValueKind {Kind}, expected {expected}.");
        }
    }

    private void RequireKindAndExactLength(TlvValueKind expectedKind, int exactBytes)
    {
        if (Kind != expectedKind || _rawValue.Length != exactBytes)
        {
            throw new InvalidDataException(
                $"TLV tag 0x{Tag:X4} requires {expectedKind} of {exactBytes} bytes, got {Kind} of {_rawValue.Length} bytes.");
        }
    }

    private void RequireKindAndMaxLength(TlvValueKind expectedKind, int maxBytes)
    {
        if (Kind != expectedKind || _rawValue.Length > maxBytes)
        {
            throw new InvalidDataException(
                $"TLV tag 0x{Tag:X4} requires {expectedKind} of <= {maxBytes} bytes, got {Kind} of {_rawValue.Length} bytes.");
        }
    }

    internal static TlvNode CreateDecoded(ushort tag, TlvValueKind kind, byte[] rawValue, IReadOnlyList<TlvNode> children)
        => new(tag, kind, rawValue, children);
}

/// <summary>
/// Binary serializer and parser for the recursive Nearby TLV wire format:
/// <c>[BE16 Tag][u8 ValueKind][BE16 ValueByteLength][ValueBytes...]</c>.
/// </summary>
public static class TlvCodec
{
    public const int NodeHeaderByteLength = 5;
    public const int MaxRecursionDepth = 32;

    public static byte[] Encode(TlvNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        ReadOnlySpan<byte> payload = node.RawValueBytes.Span;
        byte[] output = new byte[NodeHeaderByteLength + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(0, 2), node.Tag);
        output[2] = (byte)node.Kind;
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(3, 2), (ushort)payload.Length);
        payload.CopyTo(output.AsSpan(NodeHeaderByteLength));
        return output;
    }

    public static byte[] EncodeSequence(IEnumerable<TlvNode> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        List<TlvNode> list = [.. nodes];
        int totalLength = 0;
        foreach (TlvNode node in list)
        {
            totalLength += NodeHeaderByteLength + node.ValueByteLength;
        }

        byte[] buffer = new byte[totalLength];
        int offset = 0;
        foreach (TlvNode node in list)
        {
            ReadOnlySpan<byte> payload = node.RawValueBytes.Span;
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), node.Tag);
            buffer[offset + 2] = (byte)node.Kind;
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset + 3, 2), (ushort)payload.Length);
            payload.CopyTo(buffer.AsSpan(offset + NodeHeaderByteLength));
            offset += NodeHeaderByteLength + payload.Length;
        }

        return buffer;
    }

    public static TlvNode DecodeSingle(ReadOnlySpan<byte> buffer, bool validateStandardTags = false)
    {
        IReadOnlyList<TlvNode> list = DecodeSequence(buffer, validateStandardTags);
        if (list.Count != 1)
        {
            throw new InvalidDataException($"Expected exactly 1 TLV root node, decoded {list.Count}.");
        }

        return list[0];
    }

    public static IReadOnlyList<TlvNode> DecodeSequence(ReadOnlySpan<byte> buffer, bool validateStandardTags = false)
    {
        IReadOnlyList<TlvNode> nodes = DecodeSequenceCore(buffer, depth: 0);
        if (validateStandardTags)
        {
            foreach (TlvNode node in nodes)
            {
                node.ValidateStandardConstraints();
            }
        }

        return nodes;
    }

    public static TlvNode? FindTagRecursive(IEnumerable<TlvNode> nodes, NearbyTlvTag tag)
    {
        foreach (TlvNode node in nodes)
        {
            TlvNode? match = node.FindFirst(tag);
            if (match is not null)
            {
                return match;
            }
        }

        return null;
    }

    private static List<TlvNode> DecodeSequenceCore(ReadOnlySpan<byte> buffer, int depth)
    {
        if (depth > MaxRecursionDepth)
        {
            throw new InvalidDataException($"TLV container nesting exceeded maximum depth of {MaxRecursionDepth}.");
        }

        List<TlvNode> nodes = [];
        int offset = 0;
        while (offset < buffer.Length)
        {
            if (buffer.Length - offset < NodeHeaderByteLength)
            {
                throw new InvalidDataException("Truncated TLV node header.");
            }

            ushort tag = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(offset, 2));
            byte rawKind = buffer[offset + 2];
            if (rawKind is < 1 or > 5)
            {
                throw new InvalidDataException($"Unsupported TLV ValueKind {rawKind} on tag 0x{tag:X4}.");
            }

            TlvValueKind kind = (TlvValueKind)rawKind;
            ushort valueLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(offset + 3, 2));
            offset += NodeHeaderByteLength;

            if (buffer.Length - offset < valueLength)
            {
                throw new InvalidDataException(
                    $"Truncated TLV value payload on tag 0x{tag:X4}: declared {valueLength} bytes, available {buffer.Length - offset}.");
            }

            ReadOnlySpan<byte> valueSlice = buffer.Slice(offset, valueLength);
            offset += valueLength;

            switch (kind)
            {
                case TlvValueKind.Int64 when valueLength != 8:
                    throw new InvalidDataException($"TLV Int64 tag 0x{tag:X4} must be 8 bytes, got {valueLength}.");
                case TlvValueKind.Int32 when valueLength != 4:
                    throw new InvalidDataException($"TLV Int32 tag 0x{tag:X4} must be 4 bytes, got {valueLength}.");
                case TlvValueKind.Int16 when valueLength != 2:
                    throw new InvalidDataException($"TLV Int16 tag 0x{tag:X4} must be 2 bytes, got {valueLength}.");
            }

            IReadOnlyList<TlvNode> children = kind == TlvValueKind.Container
                ? DecodeSequenceCore(valueSlice, depth + 1)
                : [];

            nodes.Add(TlvNode.CreateDecoded(tag, kind, valueSlice.ToArray(), children));
        }

        return nodes;
    }
}
