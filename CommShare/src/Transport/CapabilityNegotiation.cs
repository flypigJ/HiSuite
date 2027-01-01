using System.Buffers.Binary;

namespace HwCommShare.Independent;

/// <summary>SP12 normal DCMC request / DCMS response. No account or device tokens are fabricated.</summary>
public static class CapabilityNegotiation
{
    public sealed record Request(uint ModemId, bool CallShare, bool SmsShare, bool DataShare);

    public static (uint Receiver, uint PayloadLength) ValidateEnvelope(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 20) throw new InvalidDataException("Truncated communication-sharing business header.");
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(bytes[16..]);
        if (length != bytes.Length - 20) throw new InvalidDataException("Communication-sharing business length mismatch.");
        return (BinaryPrimitives.ReadUInt32LittleEndian(bytes[12..]), length);
    }

    public static Request ParseRequest(ReadOnlySpan<byte> message)
    {
        var envelope = ValidateEnvelope(message);
        if (envelope.Receiver != 1 || envelope.PayloadLength != 64)
            throw new InvalidDataException("Unexpected capability request receiver or length.");
        var p = message[20..];
        uint modem = BinaryPrimitives.ReadUInt32LittleEndian(p[12..]);
        if (p[0] != (byte)modem || p[1] != 0x3e || p[2] != 1 || p[3] != 0x3c)
            throw new InvalidDataException("Unsupported capability request header.");
        // Only the fully recovered normal encoder is supported; unknown variants fail explicitly.
        int[] offsets = [4, 8, 16, 20, 36, 40, 44, 48, 52, 56, 60];
        uint[] values = [0, 14, 0, 1, 0, 0, 0, modem, 3, 1, 3];
        for (int i = 0; i < offsets.Length; i++)
            if (BinaryPrimitives.ReadUInt32LittleEndian(p[offsets[i]..]) != values[i])
                throw new InvalidDataException("Unsupported capability request fields.");
        uint call = BinaryPrimitives.ReadUInt32LittleEndian(p[24..]);
        uint sms = BinaryPrimitives.ReadUInt32LittleEndian(p[28..]);
        uint data = BinaryPrimitives.ReadUInt32LittleEndian(p[32..]);
        if (call > 1 || sms > 1 || data > 1)
            throw new InvalidDataException("Invalid capability sharing switch.");
        return new(modem, call == 1, sms == 1, data == 1);
    }

    public static byte[] CreateResponse(ReadOnlySpan<byte> request)
    {
        Request parsed = ParseRequest(request);
        byte[] response = new byte[48];
        BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(12), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(16), 28);
        response[20] = (byte)parsed.ModemId;
        response[21] = 0x1b; response[22] = 0x81; response[23] = 0x18;
        BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(24), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(32), 1);
        return response;
    }

    public static void SelfTest()
    {
        // Literal vector independently transcribed from SP12 SendCapabilityNegotiateRequest/Response.
        byte[] request = Convert.FromHexString(
            "0000000000000000000000000100000040000000" +
            "023E013C000000000E0000000200000000000000010000000100000000000000" +
            "0100000000000000000000000000000002000000030000000100000003000000");
        const string expected = "000000000000000000000000020000001C000000021B8118010000000000000001000000000000000000000000000000";
        if (Convert.ToHexString(CreateResponse(request)) != expected ||
            ParseRequest(request) != new Request(2, true, false, true))
            throw new InvalidOperationException("Capability wire vector failed.");
        foreach (int offset in new[] { 12, 16, 20, 21, 22, 23, 24, 28, 32, 36, 40, 56, 60, 64, 68, 72, 76, 80 })
        {
            byte[] invalid = request.ToArray(); invalid[offset] ^= 0x80;
            Reject(invalid);
        }
        byte[] badSwitch = request.ToArray(); badSwitch[44] = 2; Reject(badSwitch);
        Reject(request[..^1]); Reject([.. request, 0]); Reject(new byte[19]);
        // Valid disabled switches remain disabled in diagnostics; response does not invent switch fields.
        request[44] = request[48] = request[52] = 0;
        if (ParseRequest(request) != new Request(2, false, false, false) ||
            Convert.ToHexString(CreateResponse(request)) != expected)
            throw new InvalidOperationException("Capability switch semantics changed.");
        static void Reject(byte[] bytes)
        {
            try { CreateResponse(bytes); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Malformed capability request accepted.");
        }
    }
}
