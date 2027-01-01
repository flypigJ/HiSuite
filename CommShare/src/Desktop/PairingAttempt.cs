using System.Security.Cryptography;
using System.Text.Json;
using HwCommShare.Independent;

namespace CommShare.Desktop;

// The pairing worker never writes over a live binding. Only this attempt's
// signed result, after sending the finish message, may replace it.
internal sealed class PairingAttempt : IDisposable
{
    private readonly string live;
    private readonly bool replaceIdentity;
    internal string DirectoryPath { get; }
    internal string PinPath => Path.Combine(DirectoryPath, "input.pin");
    internal string Report => Path.Combine(DirectoryPath, "result.json");

    internal PairingAttempt(string live)
    {
        this.live = live;
        DirectoryPath = Path.Combine(live, "attempt-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(DirectoryPath);
        var original = new IndependentIdentityStore(live);
        try
        {
            original.ReadIdentity();
            File.Copy(original.IdentityPath, new IndependentIdentityStore(DirectoryPath).IdentityPath);
        }
        catch (Exception error) when (error is FileNotFoundException or CryptographicException or InvalidDataException)
        {
            replaceIdentity = true;
        }
    }

    internal bool Publish(JsonElement? result)
    {
        if (result is not { ValueKind: JsonValueKind.Object } data ||
            !IsTrue(data, "bindingSignatureVerified") || !IsTrue(data, "bindingCompleted") ||
            !IsTrue(data, "finishSent")) return false;
        var source = new IndependentBindingStore(DirectoryPath);
        var destination = new IndependentBindingStore(live);
        var identity = new IndependentIdentityStore(DirectoryPath);
        var binding = source.Read();
        try
        {
            if (binding.OwnDeviceId != identity.ReadIdentity().DeviceId) return false;
            var original = new IndependentIdentityStore(live);
            if (!replaceIdentity && original.ReadIdentity().DeviceId != binding.OwnDeviceId) return false;
            if (replaceIdentity) File.Move(identity.IdentityPath, original.IdentityPath, true);
            // A completed binding contains its own seed. The old pending seed
            // is redundant and must not be compared to the new binding.
            File.Delete(destination.PendingSeedPath);
            File.Move(source.BindingPath, destination.BindingPath, true);
            return true;
        }
        finally { CryptographicOperations.ZeroMemory(binding.OwnEd25519Seed); }
    }

    private static bool IsTrue(JsonElement data, string name) =>
        data.TryGetProperty(name, out var flag) && flag.ValueKind == JsonValueKind.True;

    public void Dispose()
    {
        foreach (var name in new[] { "identity.dpapi", "binding.dpapi", "pending-binding-seed.dpapi", "input.pin",
            "input.pin.tmp", "result.json", "result.json.progress.json", "result.json.progress.json.tmp" })
            File.Delete(Path.Combine(DirectoryPath, name));
        if (!Directory.EnumerateFileSystemEntries(DirectoryPath).Any()) Directory.Delete(DirectoryPath);
    }
}
