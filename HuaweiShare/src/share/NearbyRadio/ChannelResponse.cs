#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal sealed record ChannelResponse(uint RequestedChannel, uint Acceptance, IReadOnlyList<Field> Selected, IReadOnlyList<uint>? CommonCapabilities = null);
