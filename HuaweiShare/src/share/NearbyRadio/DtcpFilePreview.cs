#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal sealed record DtcpFilePreview(string Header1, string Header2, string Header3, string Header4, string DisplayName, long TotalBytes, IReadOnlyList<DtcpFileItem> Items);
