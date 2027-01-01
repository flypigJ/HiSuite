using System.Buffers.Binary;
using System.Security.Cryptography;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.DataProtection;

namespace HmsDiscovery;

// One explicit, revocable association for this Windows user. The protected
// value contains only a keyed comparison tag, never the HMS ID or MAC.
internal static class PhoneLink
{
    private static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ShareSuiteLocal", "HmsDiscovery");
    private static readonly string Location = Path.Combine(DirectoryPath, "phone-v1.bin");
    private static readonly string ContainerLocation = Path.Combine(DirectoryPath, "phone-v2.bin");
    internal static bool Exists => File.Exists(Location);
    internal static bool ContainerTagExists => File.Exists(ContainerLocation);

    internal static byte[] Tag(ReadOnlySpan<byte> digest, ulong device, ulong address, Guid container)
    {
        Span<byte> message = stackalloc byte[32];
        BinaryPrimitives.WriteUInt64BigEndian(message, device);
        BinaryPrimitives.WriteUInt64BigEndian(message[8..], address);
        container.TryWriteBytes(message[16..]);
        return HMACSHA256.HashData(digest, message);
    }

    internal static byte[] ContainerTag(ReadOnlySpan<byte> digest, ulong address, Guid container)
    {
        Span<byte> message = stackalloc byte[36];
        "container-v2"u8.CopyTo(message);
        BinaryPrimitives.WriteUInt64BigEndian(message[12..], address);
        container.TryWriteBytes(message[20..]);
        return HMACSHA256.HashData(digest, message);
    }

    private static async Task<byte[]?> ReadFileAsync(string path, CancellationToken token)
    {
        if (!File.Exists(path)) return null;
        try
        {
            using var file = File.OpenRead(path);
            if (file.Length is < 1 or > 4096) return null;
            byte[] bytes = new byte[file.Length];
            await file.ReadExactlyAsync(bytes, token);
            var plain = await new DataProtectionProvider().UnprotectAsync(
                CryptographicBuffer.CreateFromByteArray(bytes)).AsTask(token);
            if (plain.Length != 32) return null;
            CryptographicBuffer.CopyToByteArray(plain, out byte[] tag);
            return tag;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    internal static Task<byte[]?> ReadAsync(CancellationToken token) => ReadFileAsync(Location, token);
    internal static Task<byte[]?> ReadContainerTagAsync(CancellationToken token) => ReadFileAsync(ContainerLocation, token);

    internal static async Task SaveContainerTagAsync(byte[] tag, CancellationToken token)
    {
        if (File.Exists(ContainerLocation) &&
            await ReadContainerTagAsync(token) is { } old &&
            CryptographicOperations.FixedTimeEquals(tag, old))
            return;
        var encrypted = await new DataProtectionProvider("LOCAL=user").ProtectAsync(
            CryptographicBuffer.CreateFromByteArray(tag)).AsTask(token);
        CryptographicBuffer.CopyToByteArray(encrypted, out byte[] bytes);
        Directory.CreateDirectory(DirectoryPath);
        string temp = Path.Combine(DirectoryPath, Path.GetRandomFileName());
        try
        {
            await File.WriteAllBytesAsync(temp, bytes, token);
            File.Move(temp, ContainerLocation, overwrite: true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal static async Task SaveAsync(byte[] tag, CancellationToken token)
    {
        if (Exists)
        {
            if (await ReadAsync(token) is { } old && CryptographicOperations.FixedTimeEquals(tag, old)) return;
            throw new IOException("本机已有其他关联或关联不可读。如需更换，请先执行 account unlink。");
        }
        var encrypted = await new DataProtectionProvider("LOCAL=user").ProtectAsync(
            CryptographicBuffer.CreateFromByteArray(tag)).AsTask(token);
        CryptographicBuffer.CopyToByteArray(encrypted, out byte[] bytes);
        Directory.CreateDirectory(DirectoryPath);
        string temp = Path.Combine(DirectoryPath, Path.GetRandomFileName());
        try
        {
            await File.WriteAllBytesAsync(temp, bytes, token);
            File.Move(temp, Location);
        }
        finally { File.Delete(temp); }
    }

    internal static void Forget()
    {
        if (File.Exists(Location)) File.Delete(Location);
        if (File.Exists(ContainerLocation)) File.Delete(ContainerLocation);
    }
}
