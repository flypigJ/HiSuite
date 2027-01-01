#nullable disable warnings
using System.Net;

namespace NearbyShare;

internal sealed record P2pConfiguration(IPAddress Address, string Ssid, string Mac, string Passphrase, int Frequency, ushort Port, bool HonorExtension);
