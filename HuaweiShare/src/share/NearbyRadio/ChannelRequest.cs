#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal sealed record ChannelRequest(uint RequestedChannel, IReadOnlyList<Field> Capabilities, IReadOnlyList<uint>? CommonCapabilities = null);
