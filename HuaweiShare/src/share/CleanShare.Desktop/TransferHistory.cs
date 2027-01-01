using System.Security.Cryptography;
using System.Text.Json;

namespace CleanShare.Desktop;

internal enum TransferResult
{
    Completed, Declined, Failed, Cancelled
}

internal sealed record ShareTransfer(DateTimeOffset Time, string Name, string Peer, bool Incoming, TransferResult Result,
    string? Directory = null)
{
    internal string Status => Result switch
    {
        TransferResult.Completed => Incoming ? "已保存" : "已发送",
        TransferResult.Declined => "已拒绝",
        TransferResult.Failed => "传输失败",
        TransferResult.Cancelled => "已取消",
        _ => "未知结果"
    };
    internal string Route => "附近" + (Incoming ? " · 来自 " : " · 发往 ") + Peer;
}

// Only retain local summaries. Never persist clipboard contents.
internal sealed class TransferHistory
{
    private readonly object gate = new();
    private readonly string? path;
    private readonly bool loadFailed;
    private List<ShareTransfer> records;
    internal bool PersistenceFailed { get; private set; }

    internal TransferHistory(string? file = null)
    {
        path = file;
        records = [];
        if (file == null) return;
        try
        {
            byte[] bytes = ReceiveDataProtection.Unprotect(File.ReadAllBytes(file));
            try
            {
                var loaded = JsonSerializer.Deserialize<List<ShareTransfer>>(bytes);
                if (loaded == null || loaded.Any(r => r == null)) throw new JsonException();
                records = loaded;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or CryptographicException)
        {
            loadFailed = true;
            PersistenceFailed = true;
        }
    }

    internal ShareTransfer[] Visible()
    {
        lock (gate) return records.ToArray();
    }

    internal void Add(ShareTransfer value, bool required = false)
    {
        lock (gate)
        {
            var changed = records.Prepend(value).Take(100).ToList();
            Save(changed, required);
        }
    }

    internal void Clear()
    {
        lock (gate) Save([], true);
    }

    private void Save(List<ShareTransfer> changed, bool required)
    {
        if (loadFailed)
        {
            // Preserve the original file if it could not be decrypted.
            if (required) throw new IOException("无法读取原有传输记录，已保留原文件。请检查文件权限后重启应用。");
        }
        else if (path != null)
        {
            try
            {
                if (Path.GetDirectoryName(path) is { Length: > 0 } directory) Directory.CreateDirectory(directory);
                string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(changed);
                try
                {
                    File.WriteAllBytes(tmp, ReceiveDataProtection.Protect(bytes));
                    File.Move(tmp, path, overwrite: true);
                }
                finally { CryptographicOperations.ZeroMemory(bytes); File.Delete(tmp); }
                PersistenceFailed = false;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
            {
                PersistenceFailed = true;
                if (required) throw new IOException("无法保存本机传输记录，请检查可用空间和文件夹权限。");
            }
        }
        records = changed;
    }
}
