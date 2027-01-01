using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>Ordinary authenticated P2P module-15 control over the owned BR auth connection, JSON legacy profile.</summary>
public static class WifiDirectNegotiation
{
    public const uint ConnectionDataType = 0xFFFF0004;
    public const int P2pModule = 15;
    public const int MaximumJsonBytes = 4096;
    public sealed record InterfaceInfo(string Mac, string Ip)
    {
        public bool MacPresent => Mac.Length == 17 && Mac != "00:00:00:00:00:00";
        public bool Ipv4Present => IPAddress.TryParse(Ip, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !ip.Equals(IPAddress.Any);
        public object Metadata() => new { command = 31, macPresent = MacPresent, ipv4Present = Ipv4Present };
    }

    public static ConnectionFrame CreateInterfaceRequest(ReadOnlySpan<byte> key, long authSeq, long outerSeq, long transferSeq)
    {
        return CreateControl(key, authSeq, outerSeq, transferSeq, "{\"KEY_COMMAND_TYPE\":30,\"KEY_INTERFACE_NAME\":\"p2p0\"}"u8);
    }

    public static ConnectionFrame CreateControl(ReadOnlySpan<byte> key, long authSeq, long outerSeq, long transferSeq, ReadOnlySpan<byte> json)
    {
        if (authSeq <= 0 || (authSeq & 1) != 0 || outerSeq <= 0 || (outerSeq & 1) != 0 || transferSeq < 0)
            throw new ArgumentOutOfRangeException(nameof(authSeq));
        if (json.IsEmpty || json.Length > MaximumJsonBytes) throw new ArgumentException("Invalid P2P control payload length.");
        byte[] encrypted = SoftBusSessionCipher.Encrypt(key, authSeq, json);
        try
        {
            return new(SoftBusFrames.DeviceAuthModule, outerSeq, 3,
                SoftBusFrames.EncodeAuthentication(new(ConnectionDataType, P2pModule, transferSeq, 0, encrypted)));
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    public static byte[] Decrypt(ConnectionFrame frame, ReadOnlySpan<byte> key, long authSeq)
    {
        if (authSeq <= 0 || (authSeq & 1) != 0) throw new ArgumentOutOfRangeException(nameof(authSeq));
        if (frame.Module != SoftBusFrames.DeviceAuthModule || !P2pAuthSequence.IsOwn(P2pAuthRole.Server, frame.Sequence) ||
            frame.Payload.Length > MaximumJsonBytes + SoftBusSessionCipher.Overhead + SoftBusFrames.HeaderLength)
            throw new InvalidDataException("Invalid BR P2P control envelope.");
        var inner = SoftBusFrames.DecodeAuthentication(frame.Payload);
        if (inner.DataType != ConnectionDataType || inner.Module != P2pModule || inner.Flag != 0 || inner.Sequence < 0)
            throw new InvalidDataException("Invalid authenticated P2P control header.");
        // inner.Sequence is the sender's transfer counter, NOT authSeq or a request token.
        return SoftBusSessionCipher.Decrypt(key, authSeq, inner.Payload);
    }

    public static InterfaceInfo ParseInterfaceResponse(ReadOnlySpan<byte> json)
    {
        if (json.Length == 0 || json.Length > MaximumJsonBytes) throw new InvalidDataException("Invalid P2P response length.");
        if (json[^1] == 0) json = json[..^1];
        using var doc = JsonDocument.Parse(json.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Expected a P2P object.");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in root.EnumerateObject())
            if (!names.Add(field.Name)) throw new InvalidDataException("Duplicate P2P response key.");
        if (!root.TryGetProperty("KEY_COMMAND_TYPE", out var cmd) || cmd.ValueKind != JsonValueKind.Number || !cmd.TryGetInt32(out int command) || command != 31)
            throw new InvalidDataException("Unexpected P2P response command.");
        string mac = ReadString(root, "KEY_MAC", 17), ip = ReadString(root, "KEY_GC_IP", 15);
        if (mac.Length > 0 && (mac.Length != 17 || !mac.Split(':').All(s=>s.Length==2 && s.All(char.IsAsciiHexDigit))))
            throw new InvalidDataException("Invalid P2P interface MAC field.");
        if (ip.Length > 0 && (!IPAddress.TryParse(ip, out var parsed) || parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || parsed.ToString() != ip))
            throw new InvalidDataException("Invalid P2P interface IP field.");
        return new(mac.ToUpperInvariant(), ip);
    }

    private static string ReadString(JsonElement root, string name, int max)
    {
        if (!root.TryGetProperty(name, out var field) || field.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Missing P2P interface field.");
        string value = field.GetString()!;
        if (value.Length > max || value.Any(c=>c < ' ' || c > '~')) throw new InvalidDataException("Invalid P2P interface field.");
        return value;
    }
}
