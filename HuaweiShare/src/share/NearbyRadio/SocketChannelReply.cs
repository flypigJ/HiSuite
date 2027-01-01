#nullable disable warnings
namespace NearbyShare;

internal sealed record SocketChannelReply(uint Prefix1, uint Prefix2, SocketChannelInfo Channel);
