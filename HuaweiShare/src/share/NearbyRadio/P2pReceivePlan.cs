#nullable disable warnings
using System.Linq;

namespace NearbyShare;

internal static class P2pReceivePlan
{
	public static InitialReceivePacket Start(ChannelRequest request, P2pConfiguration configuration)
	{
		Field field = request.Capabilities.SingleOrDefault((Field f) => f.Tag == 3);
		uint requestedChannel = request.RequestedChannel;
		bool flag = ((requestedChannel == 0 || requestedChannel == 3) ? true : false);
		bool num = flag && field != null;
		WifiAbilitySummary wifiAbilitySummary = null;
		if (num)
		{
			wifiAbilitySummary = WifiAbility.ReadPublic(field.Value);
		}
		if (num && (((object)wifiAbilitySummary != null && wifiAbilitySummary.SystemType == 2) || ((object)wifiAbilitySummary != null && wifiAbilitySummary.HasHuaweiDeviceInfo)))
		{
			return new InitialReceivePacket(33u, P2pCodec.Encode(P2pCommand.SendGcInfo, P2pCodec.Configuration(configuration)), ChannelResponseDeferred: true);
		}
		return new InitialReceivePacket(4u, DataNegotiation.PackResource(2u, BleChannelNegotiation.Respond(request, 0u, 1)), ChannelResponseDeferred: false);
	}
}
