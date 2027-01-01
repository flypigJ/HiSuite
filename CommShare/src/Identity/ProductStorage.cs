using System.Text.Json;

namespace HwCommShare.Independent;

public static class ProductStorage
{
    public static string Root { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CommShareLocal");
    public static string Pairing { get; } = Path.Combine(Root, "pairing");
    public static string TargetFile { get; } = Path.Combine(Pairing, "phone.txt");
    public static string TargetNameFile { get; } = Path.Combine(Pairing, "phone-name.txt");
    public static string Session { get; } = Path.Combine(Root, "session");

    public static string PreparedSession { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "CommShareLocal", "Sessions", System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value);

    public static void WriteJson<T>(string path, T value)
    {
        string? directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        string json = JsonSerializer.Serialize(value);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        int[] backoffMs = [15, 30, 60, 120, 200];
        try
        {
            File.WriteAllText(temporary, json);
            for (int attempt = 0; attempt <= backoffMs.Length; attempt++)
            {
                try
                {
                    File.Move(temporary, path, overwrite: true);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt == backoffMs.Length)
                    {
                        File.Copy(temporary, path, overwrite: true);
                        return;
                    }
                    Thread.Sleep(backoffMs[attempt]);
                }
            }
        }
        finally
        {
            try
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }
            catch { }
        }
    }

    public static JsonElement? ReadJson(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using var json = JsonDocument.Parse(file);
            return json.RootElement.Clone();
        }
        catch (Exception error) when (error is IOException or JsonException)
        {
            return null;
        }
    }
}
