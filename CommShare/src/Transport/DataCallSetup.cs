using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>One owned SP12/v201 setup-data request (request number 27). No IP interface or route is created.</summary>
public sealed class DataCallSetup
{
    public const int RequestNumber = 27;
    public const int ResponseMessageId = 12001;
    private readonly string ownId, peerId;
    private readonly int peerModem;
    public uint Token { get; }
    public bool Sent { get; private set; }
    public Response? Result { get; private set; }

    // Do not serialize this record into diagnostic output: the strings contain private network configuration.
    public sealed record Response(uint CompletionResult, uint Status, ulong Scalar8, int Cid, int Active,
        string Type, string InterfaceName, string Addresses, string Dnses, string Gateways, string Pcscf,
        uint Scalar504, uint Scalar508, uint Token)
    {
        public bool CallActive => CompletionResult == 0 && Status == 0 && Active is 1 or 2;
        public bool HasUsableIpv4 => ValidIpv4List(Addresses, prefixes: true);
        public bool HasUsableDns => ValidIpv4List(Dnses, prefixes: false);
        public bool ConfigurationCandidate => CallActive && Type is "IP" or "IPV4V6" &&
            InterfaceName.Length > 0 && HasUsableIpv4 && HasUsableDns;
        public object Metadata() => new { CompletionResult, Status, Cid, Active, CallActive,
            HasUsableIpv4, HasUsableDns, ConfigurationCandidate, requestNumber = RequestNumber,
            tokenMatched = true, interfacePresent = InterfaceName.Length > 0 };
    }

    public DataCallSetup(string ownDeviceId, string peerDeviceId, int peerModemId, uint token)
    {
        RilEnvelope.ValidateContext(ownDeviceId, peerDeviceId, peerModemId);
        if (token is 0 or > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(token));
        ownId = ownDeviceId; peerId = peerDeviceId; peerModem = peerModemId; Token = token;
    }

    public byte[] CreateRequest()
    {
        if (Sent) throw new InvalidOperationException("A setup attempt is already pending or completed.");
        byte[] message = new byte[296];
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(12), 4);
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(16), 276);
        Span<byte> p = message.AsSpan(20);
        BinaryPrimitives.WriteUInt16LittleEndian(p, 1);
        BinaryPrimitives.WriteUInt16LittleEndian(p[2..], 5501);
        BinaryPrimitives.WriteInt32LittleEndian(p[4..], peerModem);
        Encoding.ASCII.GetBytes(peerId, p[12..140]);
        Encoding.ASCII.GetBytes(ownId, p[140..268]);
        BinaryPrimitives.WriteUInt32LittleEndian(p[268..], Token);
        // Native dataLen is 5, but the native encoder appends NO five-byte body.
        BinaryPrimitives.WriteInt32LittleEndian(p[272..], 5);
        return message;
    }

    public void MarkSent()
    {
        if (Sent) throw new InvalidOperationException("Setup request was already sent.");
        Sent = true;
    }

    public Response Observe(ReadOnlySpan<byte> message)
    {
        if (!Sent) throw new InvalidDataException("Setup response arrived without an owned pending request.");
        if (message.Length != 816 || BinaryPrimitives.ReadInt32LittleEndian(message[12..]) != 3 ||
            BinaryPrimitives.ReadInt32LittleEndian(message[16..]) != 796)
            throw new InvalidDataException("Invalid setup response Message envelope.");
        ReadOnlySpan<byte> p = message[20..];
        if (BinaryPrimitives.ReadUInt16LittleEndian(p) != 2 ||
            BinaryPrimitives.ReadUInt16LittleEndian(p[2..]) != ResponseMessageId ||
            BinaryPrimitives.ReadInt32LittleEndian(p[4..]) != 0 ||
            BinaryPrimitives.ReadInt32LittleEndian(p[8..]) != peerModem ||
            BinaryPrimitives.ReadInt32LittleEndian(p[272..]) != 520)
            throw new InvalidDataException("Invalid setup response type, modem route or body length.");
        CheckSlot(p[12..140], ownId); CheckSlot(p[140..268], peerId);
        ReadOnlySpan<byte> b = p[276..];
        uint token = BinaryPrimitives.ReadUInt32LittleEndian(b[512..]);
        if (token != Token) throw new InvalidDataException("Setup response token does not match the pending request.");
        var parsed = new Response(BinaryPrimitives.ReadUInt32LittleEndian(p[268..]),
            BinaryPrimitives.ReadUInt32LittleEndian(b), BinaryPrimitives.ReadUInt64LittleEndian(b[8..]),
            BinaryPrimitives.ReadInt32LittleEndian(b[16..]), BinaryPrimitives.ReadInt32LittleEndian(b[20..]),
            Text(b[24..104]), Text(b[104..184]), Text(b[184..264]), Text(b[264..344]),
            Text(b[344..424]), Text(b[424..504]), BinaryPrimitives.ReadUInt32LittleEndian(b[504..]),
            BinaryPrimitives.ReadUInt32LittleEndian(b[508..]), token);
        if (Result is not null && Result != parsed)
            throw new InvalidDataException("Conflicting setup responses for the same request.");
        Result = parsed;
        return parsed;
    }

    private static void CheckSlot(ReadOnlySpan<byte> slot, string expected)
    {
        if (!slot[..64].SequenceEqual(Encoding.ASCII.GetBytes(expected)))
            throw new InvalidDataException("Setup response device identity mismatch.");
        foreach (byte value in slot[64..])
            if (value != 0) throw new InvalidDataException("Invalid setup response identity padding.");
    }

    private static string Text(ReadOnlySpan<byte> slot)
    {
        int end = slot.IndexOf((byte)0);
        if (end < 0) throw new InvalidDataException("Unterminated setup response field.");
        foreach (byte value in slot[..end])
            if (value is < 32 or > 126) throw new InvalidDataException("Invalid setup response field encoding.");
        return Encoding.ASCII.GetString(slot[..end]);
    }

    private static bool ValidIpv4List(string text, bool prefixes)
    {
        string[] values = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (values.Length == 0) return false;
        foreach (string value in values)
        {
            string[] parts = value.Split('/');
            if (parts.Length > (prefixes ? 2 : 1) || (parts.Length == 2 &&
                (!int.TryParse(parts[1], out int prefix) || prefix is < 0 or > 32))) return false;
            string[] octets = parts[0].Split('.');
            if (octets.Length != 4 || octets.Any(o => o.Length is 0 or > 3 || !o.All(char.IsAsciiDigit))) return false;
            if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte first = ip.GetAddressBytes()[0];
            if (first is 0 or 127 or >= 224) return false;
        }
        return true;
    }
}
