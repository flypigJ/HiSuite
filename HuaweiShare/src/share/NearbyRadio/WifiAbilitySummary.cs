#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal sealed record WifiAbilitySummary(uint? Role, uint? SystemType, uint? ApFrequency, uint? SapFrequency, bool[] Flags, IReadOnlyList<WifiAbilityField> UnknownFields, bool HasHuaweiDeviceInfo);
