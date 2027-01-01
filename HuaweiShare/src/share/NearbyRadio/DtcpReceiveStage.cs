#nullable disable warnings
namespace NearbyShare;

internal enum DtcpReceiveStage
{
	New,
	Preparing,
	AwaitingConsent,
	Confirmed,
	Rejected,
	Failed
}
