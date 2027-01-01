#nullable disable warnings
namespace NearbyShare;

internal sealed record Frame(uint Type, uint Flag, byte[] Header, byte[] Payload);
