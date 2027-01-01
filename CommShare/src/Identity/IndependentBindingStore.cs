using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace HwCommShare.Independent;

public sealed record IndependentBinding(
    int Version,
    string Protocol,
    string GroupId,
    string GroupName,
    string GroupOwner,
    string OwnDeviceId,
    byte[] OwnEd25519Seed,
    byte[] OwnPublicKey,
    byte[] PeerAuthId,
    byte[] PeerPublicKey,
    int PeerUserType,
    string PeerConnDeviceId,
    DateTimeOffset CreatedUtc);

/// <summary>Persists this implementation's own keys and a cryptographically verified peer binding.</summary>
public sealed class IndependentBindingStore
{
    public const string SupportedProtocol = "HiChain-DL-SPEKE-v1";
    public const string EcSpekeProtocol = "HiChain-EC-SPEKE-v1";
    private const int MaximumFileBytes = 8192;
    private const int MaximumPlaintextBytes = 6144;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };
    private sealed record PendingSeed(int Version, string OwnDeviceId, byte[] Seed, DateTimeOffset CreatedUtc);

    public string PendingSeedPath { get; }
    public string BindingPath { get; }
    public bool Exists => File.Exists(BindingPath);

    public IndependentBindingStore(string stateDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        string directory = Path.GetFullPath(stateDirectory);
        PendingSeedPath = Path.Combine(directory, "pending-binding-seed.dpapi");
        BindingPath = Path.Combine(directory, "binding.dpapi");
    }

    /// <summary>The caller owns the returned copy and must zero it after use.</summary>
    public byte[] GetOrCreatePendingSeed(string ownDeviceId)
    {
        ValidateOwnDeviceId(ownDeviceId);
        if (Exists)
        {
            IndependentBinding completed = Read();
            try
            {
                EnsureOwnIdentity(completed.OwnDeviceId, ownDeviceId);
                return (byte[])completed.OwnEd25519Seed.Clone();
            }
            finally { CryptographicOperations.ZeroMemory(completed.OwnEd25519Seed); }
        }
        if (!File.Exists(PendingSeedPath))
        {
            var proposed = new PendingSeed(1, ownDeviceId, RandomNumberGenerator.GetBytes(32), DateTimeOffset.UtcNow);
            try { Publish(PendingSeedPath, "HWP1"u8, proposed); }
            finally { CryptographicOperations.ZeroMemory(proposed.Seed); }
        }
        PendingSeed pending = ReadPending();
        try
        {
            EnsureOwnIdentity(pending.OwnDeviceId, ownDeviceId);
            return (byte[])pending.Seed.Clone();
        }
        finally { CryptographicOperations.ZeroMemory(pending.Seed); }
    }

    /// <summary>Call only after verifying the peer's cryptographic proof. Existing bindings cannot be replaced.</summary>
    public void Commit(IndependentBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ValidateBinding(binding);
        IndependentBinding snapshot = binding with
        {
            OwnEd25519Seed = (byte[])binding.OwnEd25519Seed.Clone(),
            OwnPublicKey = (byte[])binding.OwnPublicKey.Clone(),
            PeerAuthId = (byte[])binding.PeerAuthId.Clone(),
            PeerPublicKey = (byte[])binding.PeerPublicKey.Clone()
        };
        try
        {
            ValidateBinding(snapshot);
            PendingSeed pending = ReadPending();
            try
            {
                EnsureOwnIdentity(pending.OwnDeviceId, snapshot.OwnDeviceId);
                if (!CryptographicOperations.FixedTimeEquals(pending.Seed, snapshot.OwnEd25519Seed))
                    throw new InvalidDataException("Binding key differs from the persisted pending key.");
            }
            finally { CryptographicOperations.ZeroMemory(pending.Seed); }

            Publish(BindingPath, "HWB1"u8, snapshot);
            IndependentBinding stored = Read();
            try
            {
                if (!Equivalent(stored, snapshot))
                    throw new InvalidOperationException("A different completed binding already exists.");
            }
            finally { CryptographicOperations.ZeroMemory(stored.OwnEd25519Seed); }
        }
        finally { CryptographicOperations.ZeroMemory(snapshot.OwnEd25519Seed); }
    }

    /// <summary>The caller must zero OwnEd25519Seed when finished using this record.</summary>
    public IndependentBinding Read()
    {
        IndependentBinding binding = ReadProtected<IndependentBinding>(BindingPath, "HWB1"u8);
        try
        {
            ValidateBinding(binding);
            if (File.Exists(PendingSeedPath))
            {
                PendingSeed pending = ReadPending();
                try
                {
                    EnsureOwnIdentity(pending.OwnDeviceId, binding.OwnDeviceId);
                    if (!CryptographicOperations.FixedTimeEquals(pending.Seed, binding.OwnEd25519Seed))
                        throw new InvalidDataException("Pending and completed binding keys disagree.");
                }
                finally { CryptographicOperations.ZeroMemory(pending.Seed); }
            }
            return binding;
        }
        catch
        {
            if (binding.OwnEd25519Seed is not null) CryptographicOperations.ZeroMemory(binding.OwnEd25519Seed);
            throw;
        }
    }

    private PendingSeed ReadPending()
    {
        PendingSeed pending = ReadProtected<PendingSeed>(PendingSeedPath, "HWP1"u8);
        try
        {
            ValidateOwnDeviceId(pending.OwnDeviceId);
            if (pending.Version != 1 || pending.Seed is null || pending.Seed.Length != 32 ||
                pending.CreatedUtc == default || pending.CreatedUtc.Offset != TimeSpan.Zero)
                throw new InvalidDataException("Pending binding key metadata is invalid.");
            return pending;
        }
        catch
        {
            if (pending.Seed is not null) CryptographicOperations.ZeroMemory(pending.Seed);
            throw;
        }
    }

    private static void ValidateBinding(IndependentBinding binding)
    {
        ValidateOwnDeviceId(binding.OwnDeviceId);
        if (binding.Version != 1 || (binding.Protocol != SupportedProtocol && binding.Protocol != EcSpekeProtocol) ||
            !ValidText(binding.GroupId) || !ValidText(binding.GroupName) || !ValidText(binding.GroupOwner) ||
            !ValidText(binding.PeerConnDeviceId) || binding.OwnEd25519Seed is not { Length: 32 } ||
            binding.OwnPublicKey is not { Length: 32 } || binding.PeerPublicKey is not { Length: 32 } ||
            binding.PeerAuthId is null || binding.PeerAuthId.Length is < 1 or > 512 ||
            binding.PeerUserType < 0 || binding.CreatedUtc == default || binding.CreatedUtc.Offset != TimeSpan.Zero)
            throw new InvalidDataException("Binding metadata, protocol or key lengths are invalid.");
    }

    private static bool ValidText(string value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 512 && !value.Contains('\0');

    private static void ValidateOwnDeviceId(string value)
    {
        if (value is null || value.Length != 64 || value.Any(c => !char.IsAsciiHexDigitUpper(c)))
            throw new InvalidDataException("Own device identity is invalid.");
    }

    private static void EnsureOwnIdentity(string actual, string expected)
    {
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
            throw new InvalidDataException("Stored binding belongs to a different local identity.");
    }

    private static bool Equivalent(IndependentBinding left, IndependentBinding right) =>
        left.Version == right.Version && left.Protocol == right.Protocol && left.GroupId == right.GroupId &&
        left.GroupName == right.GroupName && left.GroupOwner == right.GroupOwner &&
        left.OwnDeviceId == right.OwnDeviceId && left.PeerUserType == right.PeerUserType &&
        left.PeerConnDeviceId == right.PeerConnDeviceId &&
        CryptographicOperations.FixedTimeEquals(left.OwnEd25519Seed, right.OwnEd25519Seed) &&
        left.OwnPublicKey.AsSpan().SequenceEqual(right.OwnPublicKey) &&
        left.PeerAuthId.AsSpan().SequenceEqual(right.PeerAuthId) &&
        left.PeerPublicKey.AsSpan().SequenceEqual(right.PeerPublicKey);

    private static T ReadProtected<T>(string path, ReadOnlySpan<byte> magic)
    {
        byte[] envelope;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (stream.Length < 13 || stream.Length > MaximumFileBytes)
                throw new InvalidDataException("Protected binding file length is invalid.");
            envelope = new byte[(int)stream.Length];
            stream.ReadExactly(envelope);
        }
        if (!envelope.AsSpan(0, 4).SequenceEqual(magic) ||
            BinaryPrimitives.ReadInt32LittleEndian(envelope.AsSpan(4)) != 1 ||
            BinaryPrimitives.ReadInt32LittleEndian(envelope.AsSpan(8)) != envelope.Length - 12)
            throw new InvalidDataException("Protected binding file header is invalid.");
        byte[] plaintext = UserDataProtection.Unprotect(envelope.AsSpan(12).ToArray(), MaximumPlaintextBytes);
        try
        {
            return JsonSerializer.Deserialize<T>(plaintext, JsonOptions)
                ?? throw new InvalidDataException("Protected binding document is empty.");
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("Protected binding document is invalid.", exception);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    // Returns false only when another complete file already occupies the destination.
    private static bool Publish<T>(string path, ReadOnlySpan<byte> magic, T document)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(document, JsonOptions);
        byte[] ciphertext;
        try
        {
            if (plaintext.Length > MaximumPlaintextBytes)
                throw new InvalidDataException("Protected binding document exceeds the size limit.");
            ciphertext = UserDataProtection.Protect(plaintext);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
        byte[] envelope = new byte[12 + ciphertext.Length];
        if (envelope.Length > MaximumFileBytes)
            throw new InvalidDataException("Protected binding envelope exceeds the size limit.");
        magic.CopyTo(envelope);
        BinaryPrimitives.WriteInt32LittleEndian(envelope.AsSpan(4), 1);
        BinaryPrimitives.WriteInt32LittleEndian(envelope.AsSpan(8), ciphertext.Length);
        ciphertext.CopyTo(envelope, 12);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(envelope);
                stream.Flush(flushToDisk: true);
            }
            try { File.Move(temporary, path, overwrite: false); }
            catch (IOException) when (File.Exists(path)) { return false; }
            return true;
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }
}

public static class IndependentBindingSelfTest
{
    public static void Run()
    {
        string directory = Path.Combine(Path.GetTempPath(), "hwcommshare-binding-test-" + Guid.NewGuid().ToString("N"));
        var store = new IndependentBindingStore(directory);
        byte[]? seed = null;
        try
        {
            string ownId = new('A', 64);
            seed = store.GetOrCreatePendingSeed(ownId);
            byte[] repeated = new IndependentBindingStore(directory).GetOrCreatePendingSeed(ownId);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(seed, repeated))
                    throw new InvalidOperationException("Pending seed did not persist.");
            }
            finally { CryptographicOperations.ZeroMemory(repeated); }
            ExpectFailure(() => store.GetOrCreatePendingSeed(new string('B', 64)));
            var binding = new IndependentBinding(1, IndependentBindingStore.SupportedProtocol,
                "group", "test group", "owner", ownId, seed, RandomNumberGenerator.GetBytes(32),
                "peer"u8.ToArray(), RandomNumberGenerator.GetBytes(32), 0, "peer-connection", DateTimeOffset.UtcNow);
            ExpectFailure(() => store.Commit(binding with { Protocol = "HiChain-unknown" }));
            ExpectFailure(() => store.Commit(binding with { OwnPublicKey = new byte[31] }));
            ExpectFailure(() => store.Commit(binding with { OwnEd25519Seed = RandomNumberGenerator.GetBytes(32) }));
            store.Commit(binding);
            store.Commit(binding with { CreatedUtc = DateTimeOffset.UtcNow });
            IndependentBinding read = store.Read();
            try
            {
                if (read.GroupId != binding.GroupId || !read.PeerPublicKey.AsSpan().SequenceEqual(binding.PeerPublicKey) ||
                    !CryptographicOperations.FixedTimeEquals(read.OwnEd25519Seed, seed))
                    throw new InvalidOperationException("Completed binding did not roundtrip.");
            }
            finally { CryptographicOperations.ZeroMemory(read.OwnEd25519Seed); }
            ExpectFailure(() => store.Commit(binding with { GroupId = "other-group" }));
            byte[] original = File.ReadAllBytes(store.BindingPath);
            byte[] damaged = (byte[])original.Clone();
            damaged[^1] ^= 1;
            File.WriteAllBytes(store.BindingPath, damaged);
            ExpectFailure(() => store.Read());

            // Exercise the alternate explicit protocol in its own store.
            var ecStore = new IndependentBindingStore(Path.Combine(directory, "ec"));
            byte[] ecSeed = ecStore.GetOrCreatePendingSeed(ownId);
            try
            {
                var ecBinding = binding with { Protocol = IndependentBindingStore.EcSpekeProtocol, OwnEd25519Seed = ecSeed };
                ecStore.Commit(ecBinding);
                IndependentBinding ecRead = ecStore.Read();
                try
                {
                    if (ecRead.Protocol != IndependentBindingStore.EcSpekeProtocol)
                        throw new InvalidOperationException("EC-SPEKE binding protocol did not roundtrip.");
                }
                finally { CryptographicOperations.ZeroMemory(ecRead.OwnEd25519Seed); }
                ExpectFailure(() => ecStore.Commit(ecBinding with { Protocol = IndependentBindingStore.SupportedProtocol }));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ecSeed);
                if (File.Exists(ecStore.BindingPath)) File.Delete(ecStore.BindingPath);
                if (File.Exists(ecStore.PendingSeedPath)) File.Delete(ecStore.PendingSeedPath);
                Directory.Delete(Path.GetDirectoryName(ecStore.BindingPath)!, recursive: false);
            }
            ExpectFailure(() => store.GetOrCreatePendingSeed(ownId));
            if (!File.ReadAllBytes(store.BindingPath).SequenceEqual(damaged))
                throw new InvalidOperationException("Corrupted completed binding was replaced.");
            File.WriteAllBytes(store.BindingPath, original);
            byte[] pending = File.ReadAllBytes(store.PendingSeedPath);
            pending[^1] ^= 1;
            File.WriteAllBytes(store.PendingSeedPath, pending);
            ExpectFailure(() => store.Read());
        }
        finally
        {
            if (seed is not null) CryptographicOperations.ZeroMemory(seed);
            if (File.Exists(store.BindingPath)) File.Delete(store.BindingPath);
            if (File.Exists(store.PendingSeedPath)) File.Delete(store.PendingSeedPath);
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: false);
        }
    }

    private static void ExpectFailure(Action action)
    {
        try { action(); }
        catch (Exception exception) when (exception is InvalidDataException or CryptographicException or InvalidOperationException)
        {
            return;
        }
        throw new InvalidOperationException("Invalid binding scenario was accepted.");
    }
}
