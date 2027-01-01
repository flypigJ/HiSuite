using System.Security.Cryptography;

namespace CleanShare.LiveProbe;

// Test-only unattended consent is scoped to a complete, pre-hashed local batch.
// The normal receiver never loads this unless --verify-samples is supplied.
internal sealed class SampleManifest
{
    private readonly Dictionary<OfferedFile, string> hashes = new();

    private SampleManifest() { }

    public static async Task<SampleManifest> LoadAsync(string folder, CancellationToken token)
    {
        var manifest = new SampleManifest();
        long bytes = 0;
        foreach (var file in new DirectoryInfo(folder).EnumerateFiles())
        {
            if (file.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                !file.Name.StartsWith("CleanShare-", StringComparison.Ordinal) ||
                file.Extension is not (".txt" or ".bin") || manifest.hashes.Count >= 1000)
                throw new InvalidDataException("只允许包含 CleanShare- 前缀的 .txt 或 .bin 测试样本。");
            await using var stream = file.OpenRead();
            bytes = checked(bytes + stream.Length);
            if (bytes > ReceiveBatch.MaxBytes) throw new InvalidDataException("验证批次过大。");
            manifest.hashes.Add(new(ReceiveBatch.Leaf(file.Name), stream.Length),
                Convert.ToHexString(await SHA256.HashDataAsync(stream, token)));
        }
        if (manifest.hashes.Count == 0) throw new InvalidDataException("测试样本目录为空。");
        Console.WriteLine($"已预载 {manifest.hashes.Count} 个测试样本，共 {bytes:N0} 字节。");
        return manifest;
    }

    public bool Matches(IReadOnlyList<OfferedFile> files) =>
        files.Count == hashes.Count && files.Distinct().Count() == files.Count && files.All(hashes.ContainsKey);

    public void Verify(IReadOnlyList<ReceivedFileRecord> saved)
    {
        var verified = new HashSet<OfferedFile>();
        foreach (var item in saved)
        {
            string prefix = $"file_{item.FileId:D3}_";
            if (!item.SavedFileName.StartsWith(prefix, StringComparison.Ordinal)) throw new InvalidDataException();
            var file = new OfferedFile(item.SavedFileName[prefix.Length..], item.ByteLength);
            if (!verified.Add(file) || !hashes.TryGetValue(file, out var expected) || item.Sha256Hex != expected)
                throw new InvalidDataException("接收内容与测试样本 SHA-256 不匹配。");
        }
        if (verified.Count != hashes.Count) throw new InvalidDataException("测试样本不完整。");
    }
}
