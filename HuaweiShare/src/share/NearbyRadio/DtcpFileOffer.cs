#nullable disable warnings
namespace NearbyShare;

internal sealed record DtcpFileOffer(long OpaqueId, int ShareKind, DtcpFilePreview Preview);
