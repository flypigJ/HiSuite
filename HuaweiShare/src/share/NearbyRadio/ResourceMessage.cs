#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal sealed record ResourceMessage(uint Command, byte[] Body, IReadOnlyList<Field> Metadata);
