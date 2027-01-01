#nullable disable warnings
namespace NearbyShare;

internal enum KeyExchangeStage
{
	Initial,
	VersionChecked,
	VersionsSelected,
	PublicKeyBound,
	KeyExchanged,
	ReadyForChannelNegotiation,
	Failed,
	Closed
}
