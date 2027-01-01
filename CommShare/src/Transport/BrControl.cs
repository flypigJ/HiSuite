using System.Text.Json;

namespace HwCommShare.Independent;

public enum BrControlDisposition
{
    NotControl,
    Handled,
    Reply,
    CloseRequested,
    ReferenceRetryRequired,
    Unsupported,
    Invalid
}

public sealed record BrControlResult(BrControlDisposition Disposition, int? Method,
    int LocalReferenceCount, ConnectionFrame? Response, string? Detail = null);

/// <summary>
/// Control messages for one newly established, exclusively owned BR connection.
/// Call sequentially from its receive loop. This class does not perform socket or timer operations.
/// </summary>
public sealed class BrControl
{
    public const int Module = 11;
    public const int Window = 20;
    public static readonly TimeSpan ReferenceRetryDelay = TimeSpan.FromSeconds(1);
    private int localReferenceCount = 1;
    private long outgoingSequence;

    public BrControlResult Handle(ConnectionFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (frame.Module != Module) return Result(BrControlDisposition.NotControl, null);
        byte[] payload = frame.Payload;
        if (payload is null || payload.Length == 0 || payload.Length > 4096)
            return Result(BrControlDisposition.Invalid, null, "Control payload length is outside the diagnostic limit.");
        int length = payload.Length;
        if (payload[length - 1] == 0) length--;
        try
        {
            using JsonDocument document = JsonDocument.Parse(payload.AsMemory(0, length));
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !ReadInt32(root, "KEY_METHOD", out int method))
                return Result(BrControlDisposition.Invalid, null, "A numeric control method is required.");
            // Ambiguous duplicate keys are rejected before a reference update is applied.
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty property in root.EnumerateObject())
                if (!names.Add(property.Name)) return Result(BrControlDisposition.Invalid, method, "Duplicate control key.");

            switch (method)
            {
                case 1:
                    return HandleReferenceRequest(root);
                case 2:
                    if (!ReadInt32(root, "KEY_REFERENCE_NUM", out _))
                        return Result(BrControlDisposition.Invalid, method, "Reference count is missing or invalid.");
                    return Result(BrControlDisposition.Handled, method);
                case 4:
                    if (!ReadInt32(root, "KEY_WINDOWS", out _) ||
                        !root.TryGetProperty("KEY_ACK_SEQ_NUM", out JsonElement sequence) ||
                        sequence.ValueKind != JsonValueKind.Number || !sequence.TryGetInt64(out long ackSequence) || ackSequence < 0)
                        return Result(BrControlDisposition.Invalid, method, "ACK window or sequence is missing or invalid.");
                    return new BrControlResult(BrControlDisposition.Reply, method, localReferenceCount,
                        Response(new { KEY_METHOD = 5, KEY_WINDOWS = Window, KEY_ACK_SEQ_NUM = ackSequence }));
                case 5:
                    if (!ReadInt32(root, "KEY_WINDOWS", out _) ||
                        !root.TryGetProperty("KEY_ACK_SEQ_NUM", out JsonElement ack) ||
                        ack.ValueKind != JsonValueKind.Number || !ack.TryGetInt64(out long responseSequence) || responseSequence < 0)
                        return Result(BrControlDisposition.Invalid, method, "ACK response is missing numeric fields.");
                    return Result(BrControlDisposition.Unsupported, method,
                        "This receive-side helper has no pending locally initiated ACK request.");
                default:
                    return Result(BrControlDisposition.Unsupported, method, "The control method is unsupported.");
            }
        }
        catch (JsonException)
        {
            return Result(BrControlDisposition.Invalid, null, "The control payload is invalid JSON.");
        }
        catch (OverflowException)
        {
            return Result(BrControlDisposition.Invalid, null, "The control count or sequence would overflow.");
        }
    }

    private BrControlResult HandleReferenceRequest(JsonElement root)
    {
        if (!ReadInt32(root, "KEY_DELTA", out int delta) || !ReadInt32(root, "KEY_REFERENCE_NUM", out int peerCount))
            return Result(BrControlDisposition.Invalid, 1, "Reference delta or count is missing or invalid.");
        int updated = checked(localReferenceCount + delta);
        if (peerCount > 0)
        {
            localReferenceCount = updated;
            return Result(updated == 0 ? BrControlDisposition.ReferenceRetryRequired : BrControlDisposition.Handled, 1);
        }
        if (updated <= 0)
        {
            localReferenceCount = updated;
            return Result(BrControlDisposition.CloseRequested, 1);
        }
        ConnectionFrame response = Response(new { KEY_METHOD = 2, KEY_REFERENCE_NUM = updated });
        localReferenceCount = updated;
        return new BrControlResult(BrControlDisposition.Reply, 1, localReferenceCount, response);
    }

    // Call only when ReferenceRetryRequired's one-second deadline is reached.
    // The latest count is used in case another peer update arrived meanwhile.
    public ConnectionFrame CreateReferenceRetry()
        => Response(new { KEY_METHOD = 1, KEY_DELTA = 0, KEY_REFERENCE_NUM = localReferenceCount });

    private ConnectionFrame Response<T>(T fields)
    {
        long sequence = outgoingSequence;
        long next = checked(sequence + 1);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(fields);
        byte[] payload = new byte[json.Length + 1];
        json.CopyTo(payload, 0);
        outgoingSequence = next;
        return new ConnectionFrame(Module, sequence, 3, payload);
    }

    private BrControlResult Result(BrControlDisposition disposition, int? method, string? detail = null)
        => new(disposition, method, localReferenceCount, null, detail);

    private static bool ReadInt32(JsonElement root, string name, out int value)
    {
        value = 0;
        return root.TryGetProperty(name, out JsonElement element) && element.ValueKind == JsonValueKind.Number &&
            element.TryGetInt32(out value);
    }
}
