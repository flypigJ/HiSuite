#nullable disable warnings
namespace NearbyShare;

internal sealed record DtcpPreparedReceive(int PeerVersion, DtcpFileOffer Offer);
