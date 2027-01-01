using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent;

internal static class DeviceIdentityExchange
{
    internal static async Task<object> RunAsync(WindowsRfcommTransport transport, LocalIdentity identity,
        CancellationToken cancellationToken)
    {
        long sequence = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8)) & 0x7FFFFFFFFFFFFFFE;
        if (sequence == 0) sequence = 2;
        var auth = new AuthenticationFrame(0xFFFF0003, 1, sequence, 0, AuthConversation.CreateIdentityPayload(identity.DeviceId,identity.SoftBusUuid));
        await transport.WriteFrameAsync(new ConnectionFrame(14, sequence, 3,
            SoftBusFrames.EncodeAuthentication(auth)), TimeSpan.FromSeconds(5), cancellationToken);
        var frames = new List<object>();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        string outcome = "NoMatchingDeviceIdentityResponse";
        try
        {
            while (frames.Count < 16)
            {
                ConnectionFrame received = await transport.ReadFrameAsync(TimeSpan.FromSeconds(8), deadline.Token);
                var entry = new Dictionary<string, object?>
                {
                    ["module"] = received.Module, ["flag"] = received.Flag,
                    ["payloadLength"] = received.Payload.Length, ["payloadSha256"] = Program.Hash(received.Payload)
                };
                frames.Add(entry);
                if (received.Module != 14) continue;
                var response = SoftBusFrames.DecodeAuthentication(received.Payload);
                entry["dataType"] = $"0x{response.DataType:X8}";
                entry["sequenceMatches"] = response.Sequence == sequence;
                entry["authModule"] = response.Module;
                entry["authFlag"] = response.Flag;
                if (response.Sequence != sequence || response.DataType != 0xFFFF0003) continue;
                string json = Encoding.UTF8.GetString(response.Payload).TrimEnd('\0');
                using var document = JsonDocument.Parse(json);
                var root = document.RootElement;
                entry["jsonFieldNames"] = root.EnumerateObject().Select(property => property.Name).ToArray();
                bool valid = root.TryGetProperty("TECmd", out var command) && command.GetString() == "retAuthInfo" &&
                    root.TryGetProperty("TEData", out var uuid) && uuid.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrEmpty(uuid.GetString());
                entry["validDeviceIdentityResponse"] = valid;
                outcome = valid ? "DeviceIdentityExchangedAuthenticationPending" : "InvalidDeviceIdentityResponse";
                break;
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { outcome = "ReceiveDeadline"; }
        catch (TimeoutException) { outcome = "ReceiveDeadline"; }
        catch (EndOfStreamException) { outcome = "PeerClosed"; }
        return new { outcome, authenticated = false, frames };
    }

    internal static void SelfTest()
    {
        byte[] payload = AuthConversation.CreateIdentityPayload(new string('A',64),new string('B',64));
        if (payload[^1] != 0) throw new InvalidDataException("Missing protocol NUL terminator.");
        var frame = new AuthenticationFrame(0xFFFF0003, 1, 2, 0, payload);
        byte[] encoded = SoftBusFrames.EncodeAuthentication(frame);
        if (encoded.Length != payload.Length + 24 || encoded[0] != 3 || encoded[2] != 255)
            throw new InvalidDataException("Authentication wire layout mismatch.");
        var decoded = SoftBusFrames.DecodeAuthentication(encoded);
        if (decoded.Sequence != 2 || !decoded.Payload.AsSpan().SequenceEqual(payload))
            throw new InvalidDataException("Authentication roundtrip mismatch.");
    }
}
