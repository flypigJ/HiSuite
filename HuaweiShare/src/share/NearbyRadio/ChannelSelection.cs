#nullable disable warnings
namespace NearbyShare;

internal sealed record ChannelSelection(uint Channel, byte Role, uint Acceptance, uint Frequency);
