#nullable disable warnings
using System;

namespace NearbyShare;

internal sealed record SharePeer(ulong Address, string AddressType, short Rssi, DateTimeOffset Seen, string Carrier, byte Kind, string? Name, byte[]? PublicHash, int PayloadLength, string Layout);
