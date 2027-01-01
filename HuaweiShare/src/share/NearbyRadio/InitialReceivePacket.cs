#nullable disable warnings
namespace NearbyShare;

internal sealed record InitialReceivePacket(uint MessageType, byte[] Payload, bool ChannelResponseDeferred);
