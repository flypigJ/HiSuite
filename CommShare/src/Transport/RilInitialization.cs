using System.Security.Cryptography;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>
/// Bounded normal client initialization. Confirmation is the peer's id4/flag1 after our id4/flag0.
/// Prepared responses must be sent on the same authenticated signal channel by the caller.
/// This class does not implement arbitrary modem requests or shared IP traffic.
/// </summary>
public sealed class RilInitialization
{
    public sealed record Result(string Kind, byte[]? Response)
    {
        public short MessageId { get; init; }
    }
    public const int MaximumResponses = 8;
    private readonly string ownId, peerId;
    private readonly int peerModemId;
    private byte[]? pendingHandshakeFingerprint;
    public bool HandshakeConfirmed { get; private set; }
    public bool VersionSupportResponded { get; private set; }
    public int ResponsesPrepared { get; private set; }

    public RilInitialization(string ownId, string peerId, int peerModemId)
    {
        RilEnvelope.ValidateContext(ownId, peerId, peerModemId);
        this.ownId = ownId; this.peerId = peerId; this.peerModemId = peerModemId;
    }

    public Result Handle(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        short id = RilEnvelope.ReadMessageId(message);
        if (id is not (4 or 14023)) return new("Unsupported", null) { MessageId = id };
        var parsed = RilEnvelope.ParseInitialization(message, ownId, peerId, peerModemId);
        try
        {
            if (id == 14023)
            {
                if (parsed.Body[0] > 1) throw new InvalidDataException("Invalid RIL version-support flag.");
                if (parsed.Body[0] == 1) return new("VersionSupportAcknowledgment", null) { MessageId = id };
                Result result = Prepare("VersionSupportResponsePrepared", id, [1]);
                VersionSupportResponded = true;
                return result;
            }

            byte flag = parsed.Body[65];
            if (parsed.Body[0] != 0) throw new NotSupportedException("Expected the authenticated phone's RIL device type.");
            if (flag > 1) throw new InvalidDataException("Invalid RIL handshake flag.");
            // Version 201 is the implemented current-SP12 control protocol. No fallback is guessed.
            if (parsed.Body[66] != 201 || !parsed.Body.AsSpan(67, 5).Contains((byte)201))
                throw new NotSupportedException("RIL version 201 was not mutually supported.");
            byte[] fingerprintInput = parsed.Body.ToArray(); fingerprintInput[65] = 0;
            byte[] fingerprint = SHA256.HashData(fingerprintInput);
            CryptographicOperations.ZeroMemory(fingerprintInput);
            if (pendingHandshakeFingerprint is not null &&
                !CryptographicOperations.FixedTimeEquals(pendingHandshakeFingerprint, fingerprint))
                throw new InvalidDataException("RIL handshake context changed during initialization.");
            if (flag == 1)
            {
                if (pendingHandshakeFingerprint is null)
                    throw new InvalidDataException("Unexpected RIL server confirmation before client handshake.");
                bool repeated = HandshakeConfirmed;
                HandshakeConfirmed = true;
                return new(repeated ? "DuplicateHandshakeConfirmation" : "HandshakeConfirmed", null) { MessageId = id };
            }
            if (HandshakeConfirmed) return new("DuplicateHandshakeAfterConfirmation", null) { MessageId = id };
            byte[] body = new byte[72];
            // DModem PC mapping: phone 0x0E -> 0, pad 0x11 -> 1, 2in1 0xA2F -> 2,
            // fallback/unknown -> 3. This host presents as a MateBook Pro S (2in1).
            body[0] = 2;
            // Use the same Windows display name as SoftBus/DeviceManager; leave
            // the final byte of the 64-byte field as the NUL terminator.
            Encoding.UTF8.GetBytes(
                WindowsDeviceInfo.ProtocolName(WindowsDeviceInfo.AdvertisedName(), 63),
                body.AsSpan(1, 64));
            body[65] = 0; body[66] = 201;
            body[67] = 101; body[68] = 201;
            Result response = Prepare("HandshakeResponsePrepared", id, body);
            pendingHandshakeFingerprint ??= fingerprint;
            return response;
        }
        finally { CryptographicOperations.ZeroMemory(parsed.Body); }
    }

    private Result Prepare(string kind, short id, ReadOnlySpan<byte> body)
    {
        if (ResponsesPrepared >= MaximumResponses)
            throw new InvalidDataException("RIL initialization response limit reached.");
        byte[] response = RilEnvelope.CreateInitialization(id, body, ownId, peerId, peerModemId);
        ResponsesPrepared++;
        return new(kind, response) { MessageId = id };
    }
}
