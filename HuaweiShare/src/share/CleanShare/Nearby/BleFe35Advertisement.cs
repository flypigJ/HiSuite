using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace CleanShare.Nearby;

/// <summary>
/// BLE 0xFE35 service UUIDs and dual-segment P2P discovery frame codec.
/// </summary>
public static class BleFe35Constants
{
    public const ushort ServiceUuid16 = 0xFE35;
    public static readonly Guid ServiceUuid128 = new("0000FE35-0000-1000-8000-00805F9B34FB");
    public static readonly Guid GattDeviceNameUuid = new("00002A00-0000-1000-8000-00805F9B34FB");
    public static readonly Guid GattAppearanceUuid = new("00002A01-0000-1000-8000-00805F9B34FB");

    public const int VirtualHardwareIdLength = 6;
    public const int ShortEndpointIdLength = 8;
    public const byte StandardP2pChannelMode = 2;

    public const byte SegmentAType = 0x01;
    public const byte SegmentBType = 0x02;
    public const int SegmentAWireLength = 19;
    public const int SegmentBHeaderLength = 6;
}

/// <summary>
/// Primary BLE 0xFE35 advertisement segment containing discovery flags, P2P channel mode,
/// 6-byte synthetic virtual link address, and 8-byte ASCII short endpoint identifier.
/// </summary>
public sealed class BleSegmentA
{
    private readonly byte[] _virtualHardwareId;

    public byte Flags { get; }
    public byte ChannelMode { get; }
    public string ShortEndpointId { get; }

    public ReadOnlySpan<byte> VirtualHardwareId => _virtualHardwareId;

    public BleSegmentA(
        ReadOnlySpan<byte> virtualHardwareId,
        string shortEndpointId,
        byte channelMode = BleFe35Constants.StandardP2pChannelMode,
        byte flags = 0x03)
    {
        if (virtualHardwareId.Length != BleFe35Constants.VirtualHardwareIdLength)
        {
            throw new ArgumentException(
                $"Virtual hardware ID must be exactly {BleFe35Constants.VirtualHardwareIdLength} bytes.",
                nameof(virtualHardwareId));
        }

        if (channelMode != BleFe35Constants.StandardP2pChannelMode)
        {
            throw new ArgumentOutOfRangeException(
                nameof(channelMode),
                channelMode,
                $"Channel mode must equal {BleFe35Constants.StandardP2pChannelMode}.");
        }

        ArgumentNullException.ThrowIfNull(shortEndpointId);
        if (shortEndpointId.Length != BleFe35Constants.ShortEndpointIdLength)
        {
            throw new ArgumentException(
                $"Short endpoint identifier must be an {BleFe35Constants.ShortEndpointIdLength}-character ASCII string.",
                nameof(shortEndpointId));
        }

        foreach (char ch in shortEndpointId)
        {
            if (ch is < (char)0x20 or > (char)0x7E)
            {
                throw new ArgumentException(
                    "Short endpoint identifier must contain printable ASCII characters only.",
                    nameof(shortEndpointId));
            }
        }

        _virtualHardwareId = virtualHardwareId.ToArray();
        ShortEndpointId = shortEndpointId;
        ChannelMode = channelMode;
        Flags = flags;
    }

    public static byte[] ParseMacAddress(string macText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(macText);
        string[] parts = macText.Split(':');
        if (parts.Length != BleFe35Constants.VirtualHardwareIdLength)
        {
            throw new FormatException("Hardware address string must have 6 colon-separated hex octets.");
        }

        byte[] result = new byte[BleFe35Constants.VirtualHardwareIdLength];
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length != 2 || !byte.TryParse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out result[i]))
            {
                throw new FormatException($"Invalid hex octet '{parts[i]}' at index {i}.");
            }
        }

        return result;
    }

    public string FormatVirtualHardwareId()
    {
        return string.Create(17, _virtualHardwareId, static (span, bytes) =>
        {
            const string Hex = "0123456789ABCDEF";
            for (int i = 0; i < 6; i++)
            {
                int pos = i * 3;
                span[pos] = Hex[bytes[i] >> 4];
                span[pos + 1] = Hex[bytes[i] & 0x0F];
                if (i < 5)
                {
                    span[pos + 2] = ':';
                }
            }
        });
    }

    public byte[] Encode()
    {
        byte[] buffer = new byte[BleFe35Constants.SegmentAWireLength];
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, 2), BleFe35Constants.ServiceUuid16);
        buffer[2] = BleFe35Constants.SegmentAType;
        buffer[3] = Flags;
        buffer[4] = ChannelMode;
        _virtualHardwareId.CopyTo(buffer.AsSpan(5, BleFe35Constants.VirtualHardwareIdLength));
        Encoding.ASCII.GetBytes(ShortEndpointId, buffer.AsSpan(11, BleFe35Constants.ShortEndpointIdLength));
        return buffer;
    }

    public static BleSegmentA Decode(ReadOnlySpan<byte> wireBytes)
    {
        if (wireBytes.Length != BleFe35Constants.SegmentAWireLength)
        {
            throw new InvalidDataException(
                $"BLE SegmentA must be {BleFe35Constants.SegmentAWireLength} bytes, got {wireBytes.Length}.");
        }

        ushort uuid = BinaryPrimitives.ReadUInt16BigEndian(wireBytes[..2]);
        if (uuid != BleFe35Constants.ServiceUuid16)
        {
            throw new InvalidDataException($"Unexpected BLE service UUID 0x{uuid:X4}; expected 0xFE35.");
        }

        if (wireBytes[2] != BleFe35Constants.SegmentAType)
        {
            throw new InvalidDataException($"Unexpected BLE segment type 0x{wireBytes[2]:X2} for SegmentA.");
        }

        byte flags = wireBytes[3];
        byte channelMode = wireBytes[4];
        if (channelMode != BleFe35Constants.StandardP2pChannelMode)
        {
            throw new InvalidDataException($"Unsupported BLE P2P channel mode {channelMode}; expected 2.");
        }

        ReadOnlySpan<byte> macBytes = wireBytes.Slice(5, BleFe35Constants.VirtualHardwareIdLength);
        ReadOnlySpan<byte> idBytes = wireBytes.Slice(11, BleFe35Constants.ShortEndpointIdLength);
        foreach (byte b in idBytes)
        {
            if (b is < 0x20 or > 0x7E)
            {
                throw new InvalidDataException("SegmentA short endpoint identifier contains non-ASCII byte.");
            }
        }

        string shortId = Encoding.ASCII.GetString(idBytes);
        return new BleSegmentA(macBytes, shortId, channelMode, flags);
    }
}

/// <summary>
/// Secondary BLE 0xFE35 advertisement segment carrying encrypted extended negotiation parameters.
/// </summary>
public sealed class BleSegmentB
{
    private readonly byte[] _encryptedPayload;

    public byte ProtocolGeneration { get; }
    public ReadOnlyMemory<byte> EncryptedPayload => _encryptedPayload;

    public BleSegmentB(ReadOnlySpan<byte> encryptedPayload, byte protocolGeneration = 1)
    {
        if (encryptedPayload.Length > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(encryptedPayload), "SegmentB payload exceeds 65535 bytes.");
        }

        ProtocolGeneration = protocolGeneration;
        _encryptedPayload = encryptedPayload.ToArray();
    }

    public byte[] Encode()
    {
        byte[] buffer = new byte[BleFe35Constants.SegmentBHeaderLength + _encryptedPayload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, 2), BleFe35Constants.ServiceUuid16);
        buffer[2] = BleFe35Constants.SegmentBType;
        buffer[3] = ProtocolGeneration;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(4, 2), (ushort)_encryptedPayload.Length);
        _encryptedPayload.CopyTo(buffer.AsSpan(BleFe35Constants.SegmentBHeaderLength));
        return buffer;
    }

    public static BleSegmentB Decode(ReadOnlySpan<byte> wireBytes)
    {
        if (wireBytes.Length < BleFe35Constants.SegmentBHeaderLength)
        {
            throw new InvalidDataException("BLE SegmentB frame is truncated.");
        }

        ushort uuid = BinaryPrimitives.ReadUInt16BigEndian(wireBytes[..2]);
        if (uuid != BleFe35Constants.ServiceUuid16)
        {
            throw new InvalidDataException($"Unexpected BLE service UUID 0x{uuid:X4}; expected 0xFE35.");
        }

        if (wireBytes[2] != BleFe35Constants.SegmentBType)
        {
            throw new InvalidDataException($"Unexpected BLE segment type 0x{wireBytes[2]:X2} for SegmentB.");
        }

        byte generation = wireBytes[3];
        ushort payloadLen = BinaryPrimitives.ReadUInt16BigEndian(wireBytes.Slice(4, 2));
        if (wireBytes.Length != BleFe35Constants.SegmentBHeaderLength + payloadLen)
        {
            throw new InvalidDataException(
                $"BLE SegmentB length mismatch: expected {BleFe35Constants.SegmentBHeaderLength + payloadLen}, got {wireBytes.Length}.");
        }

        return new BleSegmentB(wireBytes.Slice(BleFe35Constants.SegmentBHeaderLength, payloadLen), generation);
    }
}

/// <summary>
/// Dual-segment BLE 0xFE35 P2P discovery bundle combining SegmentA and SegmentB.
/// </summary>
public sealed record BleDualSegmentAdvertisement(BleSegmentA SegmentA, BleSegmentB SegmentB)
{
    public byte[] Encode()
    {
        byte[] segA = SegmentA.Encode();
        byte[] segB = SegmentB.Encode();
        byte[] packet = new byte[4 + segA.Length + segB.Length];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), (ushort)segA.Length);
        segA.CopyTo(packet.AsSpan(2));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2 + segA.Length, 2), (ushort)segB.Length);
        segB.CopyTo(packet.AsSpan(4 + segA.Length));
        return packet;
    }

    public static BleDualSegmentAdvertisement Decode(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 4)
        {
            throw new InvalidDataException("Dual-segment BLE advertisement packet is too short.");
        }

        ushort segALen = BinaryPrimitives.ReadUInt16BigEndian(packet[..2]);
        if (packet.Length < 4 + segALen)
        {
            throw new InvalidDataException("Dual-segment BLE advertisement SegmentA slice exceeds packet length.");
        }

        BleSegmentA segmentA = BleSegmentA.Decode(packet.Slice(2, segALen));
        ushort segBLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2 + segALen, 2));
        if (packet.Length != 4 + segALen + segBLen)
        {
            throw new InvalidDataException("Dual-segment BLE advertisement SegmentB length mismatch.");
        }

        BleSegmentB segmentB = BleSegmentB.Decode(packet.Slice(4 + segALen, segBLen));
        return new BleDualSegmentAdvertisement(segmentA, segmentB);
    }
}
