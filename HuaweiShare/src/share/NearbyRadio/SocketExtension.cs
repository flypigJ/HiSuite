#nullable disable warnings
using System.Collections.Generic;

namespace NearbyShare;

internal abstract record SocketExtension
{
	internal sealed record Legacy(byte[] Data) : SocketExtension();

	internal sealed record Parameters(IReadOnlyList<Field> Fields) : SocketExtension();
}
