using System.Text.Json;

namespace CommShare.Desktop;

// Animation is for the app's own indicators only. The system slot follows the actual route.
internal readonly record struct SignalFrame(int? Bars, string? Radio, string? Network, bool Connecting, Traffic Activity = Traffic.None)
{
    internal bool ShowOnTaskbar => !Connecting && Network == "phone";
    internal bool Connected => !Connecting && Network is not null;
    internal string TrayText => Connected ? "通信共享已连接" : "通信共享未连接";

    internal static SignalFrame ForSession(bool ready, bool stopping, string? network,
        SignalReading reading, int step, bool animate)
    {
        if (stopping) return default;
        if (ready) return new(reading.Bars, reading.Radio, network ?? "unknown", false);
        return new(animate ? Math.Min(step % 7, 5) : null, null, null, true);
    }
}

[Flags]
internal enum Traffic : byte { None = 0, Upload = 1, Download = 2 }

// The NAT table is private to the phone link. Computer Wi-Fi and Ethernet
// bypass it. These are payload bytes, not carrier-billed bytes or packet counts.
internal readonly record struct LinkUsage(long Uploaded, long Downloaded)
{
    private static readonly string[] Units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];

    internal static LinkUsage? Read(JsonElement? status)
    {
        if (status is not { ValueKind: JsonValueKind.Object } root ||
            !root.TryGetProperty("nat", out var nat) || nat.ValueKind != JsonValueKind.Object ||
            !MobileTraffic.Counter(nat, "OutboundPayloadBytes", out long sent) ||
            !MobileTraffic.Counter(nat, "InboundPayloadBytes", out long received)) return null;
        return new(sent, received);
    }

    internal static string Format(decimal bytes)
    {
        int unit = 0;
        while (bytes >= 1024 && unit < Units.Length - 1) { bytes /= 1024; unit++; }
        return $"{bytes:0.##} {Units[unit]}";
    }

    internal string Total => Format((decimal)Uploaded + Downloaded);
}

// Use payload deltas so that a TCP ACK on a download doesn't light the upload
// arrow. A desktop update can briefly coexist with an older packet-only engine.
internal sealed class MobileTraffic
{
    private const int IntervalMs = 1000;
    private DateTimeOffset sample, publishedAt;
    private long outbound, inbound;
    private bool payload;
    private Traffic pending, last;

    internal void Reset()
    {
        sample = publishedAt = default;
        pending = last = Traffic.None;
    }

    // A file notification or an early WM_TIMER must not postpone a pending
    // direction for another whole second. Reuse the popup's one UI timer.
    internal int RefreshIn(DateTimeOffset now) => publishedAt == default ? IntervalMs :
        (int)Math.Clamp(Math.Ceiling(IntervalMs - (now - publishedAt).TotalMilliseconds), 16, IntervalMs);

    internal Traffic Observe(JsonElement? status, DateTimeOffset now)
    {
        if (status is not { ValueKind: JsonValueKind.Object } root ||
            !root.TryGetProperty("timeUtc", out var timestamp) || timestamp.ValueKind != JsonValueKind.String ||
            !timestamp.TryGetDateTimeOffset(out var time) || time > now || now - time > TimeSpan.FromSeconds(2.5) ||
            !root.TryGetProperty("nat", out var nat) || nat.ValueKind != JsonValueKind.Object)
        {
            Reset();
            return Traffic.None;
        }
        bool bytes = nat.TryGetProperty("OutboundPayloadBytes", out _) || nat.TryGetProperty("InboundPayloadBytes", out _);
        if (!Counter(nat, bytes ? "OutboundPayloadBytes" : "Outbound", out long sent) ||
            !Counter(nat, bytes ? "InboundPayloadBytes" : "Inbound", out long received))
        {
            Reset();
            return Traffic.None;
        }
        if (time != sample)
        {
            bool comparable = sample != default && bytes == payload && time > sample &&
                time - sample <= TimeSpan.FromSeconds(3) && sent >= outbound && received >= inbound;
            if (!comparable)
            {
                publishedAt = now;
                pending = last = Traffic.None;
            }
            else
            {
                if (sent > outbound) pending |= Traffic.Upload;
                if (received > inbound) pending |= Traffic.Download;
            }
            (sample, outbound, inbound, payload) = (time, sent, received, bytes);
        }
        // Keep brief transfers between engine samples. A second of activity
        // produces one shared frame for the popup and taskbar.
        if (now - publishedAt >= TimeSpan.FromMilliseconds(IntervalMs))
        {
            publishedAt = now;
            last = pending;
            pending = Traffic.None;
        }
        return last;
    }

    internal static bool Counter(JsonElement nat, string key, out long count)
    {
        count = 0;
        return nat.TryGetProperty(key, out var field) && field.ValueKind == JsonValueKind.Number &&
            field.TryGetInt64(out count) && count >= 0;
    }
}
