using System.Text.Json;
namespace HwCommShare.Independent;
internal static class P2pAuthJson
{
    internal static JsonDocument Parse(ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length>P2pTcpAuthenticationServer.MaximumFrameBytes || bytes.IsEmpty)throw new InvalidDataException("Invalid P2P JSON length.");
        if(bytes[^1]==0)bytes=bytes[..^1];
        var doc=JsonDocument.Parse(bytes.ToArray(),new JsonDocumentOptions{MaxDepth=16});
        try{CheckDuplicateKeys(doc.RootElement);return doc;}catch{doc.Dispose();throw;}
    }
    private static void CheckDuplicateKeys(JsonElement node)
    {
        if(node.ValueKind==JsonValueKind.Object){var names=new HashSet<string>(StringComparer.Ordinal);foreach(var p in node.EnumerateObject()){if(!names.Add(p.Name))throw new InvalidDataException("Duplicate authentication JSON key.");CheckDuplicateKeys(p.Value);}}
        else if(node.ValueKind==JsonValueKind.Array)foreach(var item in node.EnumerateArray())CheckDuplicateKeys(item);
    }
}
