using System.Buffers.Binary;
using System.Security.Cryptography;
using Windows.Devices.Bluetooth;

namespace HmsDiscovery;

internal readonly record struct Endpoint(ulong Address, BluetoothAddressType Type);

// These are broadcast hints only. Never authorize a transfer or pairing with them.
internal sealed class AccountHints(TimeProvider? liveClock = null)
{
    private sealed class Evidence
    {
        public long FirstSeen;
        public bool Matched, ShareMatched, Conflict;
        public ulong Device, Summary;
    }

    private static readonly byte[] Anonymous = SHA256.HashData("0"u8);
    private readonly Dictionary<Endpoint, Evidence> seen = [];
    private int reports;
    internal int ObservationStamp { get; private set; }

    // An always-on observer must not combine this offer with a broadcast from
    // a previous transfer or an earlier login. One-shot scans already end on a deadline.
    private bool Expired(Evidence item) => liveClock != null
        && liveClock.GetElapsedTime(item.FirstSeen) >= TimeSpan.FromSeconds(30);

    private void RemoveExpired()
    {
        if (liveClock == null) return;
        foreach (var entry in seen)
            if (Expired(entry.Value)) seen.Remove(entry.Key);
    }

    internal void Add(Endpoint id, ReadOnlySpan<byte> data, ReadOnlySpan<byte> digest)
    {
        if (id.Address is 0 or >= 0xffffffffffff || digest.Length != 32 ||
            digest[..2] is [0, 0] || digest[..2].SequenceEqual(Anonymous.AsSpan(0, 2))) return;
        ulong device = 0, summary = 0;
        int length, offset;
        // FE35 0E, summary TLV 0/6 followed by account TLV 1/7.
        if (data.Length == 24 && data[0] == 0x0e && data[9] == 6 && data[16] == 0x27)
        {
            summary = BinaryPrimitives.ReadUInt64BigEndian(data[10..]) >> 16;
            if (summary is 0 or 0xffffffffffff) return;
            length = 7;
            offset = 17;
        }
        // Companion announcement carries the full eight-byte device hint, no account.
        else if (data.Length == 13 && data is [0x2f, 3, _, 3, ..])
        {
            device = BinaryPrimitives.ReadUInt64BigEndian(data[4..]);
            length = offset = 0;
        }
        else if (data.Length is 22 or 25 && data is [0xee, 0xfd, 6, 5, 0xa9, ..] &&
            data[9] == 0x10 && data[13] == 0x0e)
        {
            device = BinaryPrimitives.ReadUInt64BigEndian(data[14..]);
            length = 2;
            offset = 5;
        }
        else return;
        if (!seen.TryGetValue(id, out var item) || Expired(item))
        {
            if (seen.Count >= 256) RemoveExpired();
            if (seen.Count >= 256) return;
            seen[id] = item = new() { FirstSeen = liveClock?.GetTimestamp() ?? 0 };
        }
        // Recheck the account when evidence changes, including a conflict that
        // retracts a candidate. Repeated identical packets only affect counts.
        var before = (item.Device, item.Summary, item.Matched, item.ShareMatched, item.Conflict);
        if (device != 0)
        {
            item.Conflict |= item.Device != 0 && item.Device != device;
            item.Device = device;
        }
        if (summary != 0)
        {
            item.Conflict |= item.Summary != 0 && item.Summary != summary;
            item.Summary = summary;
        }
        if (length > 0)
        {
            bool match = data.Slice(offset, length).SequenceEqual(digest[..length]);
            item.Conflict |= !match;
            item.Matched |= match;
            item.ShareMatched |= match && length == 7;
            if (match) reports++;
        }
        if (before != (item.Device, item.Summary, item.Matched, item.ShareMatched, item.Conflict))
            ObservationStamp++;
    }

    internal AccountMatches Resolve()
    {
        RemoveExpired();
        var result = new AccountMatches { ReportCount = reports };
        var conflicts = new HashSet<ulong>();
        foreach (var (id, e) in seen)
        {
            if (e.Conflict || (e.Device != 0 && e.Summary != 0 && e.Device >> 16 != e.Summary))
            {
                result.Rejected.Add(id.Address);
                if (e.Device != 0) conflicts.Add(e.Device);
            }
        }
        foreach (var (id, e) in seen)
        {
            if (conflicts.Contains(e.Device)) result.Rejected.Add(id.Address);
        }
        foreach (var (id, e) in seen)
        {
            if (!e.Matched || result.Rejected.Contains(id.Address)) continue;
            result.Observed.Add(id);
            if (e.Device is not (0 or ulong.MaxValue) && e.Device >> 16 != 0)
            {
                result.Devices[id] = e.Device;
                if (e.ShareMatched && e.Device >> 16 == e.Summary) result.Linkable.Add(id);
            }
        }
        return result;
    }
}

public sealed class AccountMatches
{
    private readonly long capturedAt = TimeProvider.System.GetTimestamp();
    internal bool IsRecent => TimeProvider.System.GetElapsedTime(capturedAt) < TimeSpan.FromSeconds(30);
    internal readonly HashSet<Endpoint> Observed = [];
    internal readonly HashSet<Endpoint> Linkable = [];
    internal readonly HashSet<Endpoint> Linked = [];
    internal readonly HashSet<ulong> Rejected = [];
    internal readonly Dictionary<Endpoint, ulong> Devices = [];
    internal readonly HashSet<ulong> Classic = [];
    internal readonly HashSet<ulong> RelatedLe = [];
    public int ReportCount { get; internal set; }
    public int AddressCount => Observed.Count;
    public int PairedPhoneCount => Classic.Count;
    public bool IsPairedPhone(ulong address) => Classic.Contains(address);
    public bool CanAssociate(ulong address, BluetoothAddressType type) =>
        !Rejected.Contains(address) && Linkable.Contains(new(address, type));
    public bool IsLinked(ulong address, BluetoothAddressType type) =>
        CanAssociate(address, type) && Linked.Contains(new(address, type));
    public bool IsCandidate(ulong address, BluetoothAddressType type) =>
        !Rejected.Contains(address) && (Observed.Contains(new(address, type)) || RelatedLe.Contains(address));
}
