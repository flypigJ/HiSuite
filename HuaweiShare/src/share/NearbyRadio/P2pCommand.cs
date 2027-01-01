#nullable disable warnings
namespace NearbyShare;

internal enum P2pCommand : uint
{
	GetGcMacRequest = 1u,
	GetGcMacResponse = 2u,
	SendGcInfo = 3u,
	RequestJoin = 4u,
	DisconnectRequest = 5u,
	DisconnectResponse = 6u,
	LinkReuseRequest = 7u,
	LinkReuseResponse = 8u,
	Diagnostics = 15u
}
