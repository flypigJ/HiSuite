using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace HwCommShare.Independent;

/// <summary>Consumes an atomically published one-time PIN file without logging its contents.</summary>
public static class PinInput
{
    /// <summary>
    /// The publisher writes a separate temporary file, closes it, then moves it to path.
    /// The caller must zero the returned six-byte buffer after its last use.
    /// An opened file is consumed even if its contents are invalid or reading is cancelled.
    /// </summary>
    public static async Task<byte[]> WaitAsync(string path, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > uint.MaxValue - 1)
            throw new ArgumentOutOfRangeException(nameof(timeout));
        string fullPath = Path.GetFullPath(path);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            while (true)
            {
                deadline.Token.ThrowIfCancellationRequested();
                FileStream? input = TryOpen(fullPath);
                if (input is not null)
                {
                    await using (input.ConfigureAwait(false))
                        return await ConsumeAsync(input, deadline.Token).ConfigureAwait(false);
                }
                await Task.Delay(100, deadline.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("Timed out waiting for the one-time PIN file.");
        }
    }

    private static FileStream? TryOpen(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None,
                bufferSize: 16, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        catch (IOException exception) when ((exception.HResult & 0xFFFF) is 32 or 33)
        {
            // A producer may still hold its handle immediately after publication.
            return null;
        }
    }

    private static async Task<byte[]> ConsumeAsync(FileStream input, CancellationToken cancellationToken)
    {
        long length = input.Length;
        if (length is < 6 or > 8)
            throw new InvalidDataException("The one-time PIN file must contain six ASCII digits.");
        byte[] content = new byte[(int)length];
        try
        {
            await input.ReadExactlyAsync(content, cancellationToken).ConfigureAwait(false);
            if ((length == 7 && content[6] != (byte)'\n') ||
                (length == 8 && (content[6] != (byte)'\r' || content[7] != (byte)'\n')))
                throw new InvalidDataException("The one-time PIN file has an invalid line ending.");
            for (int index = 0; index < 6; index++)
            {
                if (content[index] < (byte)'0' || content[index] > (byte)'9')
                    throw new InvalidDataException("The one-time PIN file must contain six ASCII digits.");
            }
            cancellationToken.ThrowIfCancellationRequested();
            return content.AsSpan(0, 6).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }
}

public static class PinInputSelfTest
{
    public static async Task RunAsync()
    {
        string directory = Path.Combine(Path.GetTempPath(), "hwcommshare-pin-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "pin.once");
        string staging = Path.Combine(directory, "pin.pending");
        try
        {
            foreach (string ending in new[] { "", "\n", "\r\n" })
            {
                Task<byte[]> waiting = PinInput.WaitAsync(path, TimeSpan.FromSeconds(5), CancellationToken.None);
                await File.WriteAllTextAsync(staging, "123456" + ending).ConfigureAwait(false);
                File.Move(staging, path);
                byte[] pin = await waiting.ConfigureAwait(false);
                try
                {
                    if (!pin.AsSpan().SequenceEqual("123456"u8) || File.Exists(path))
                        throw new InvalidOperationException("PIN publication or consumption failed.");
                }
                finally { CryptographicOperations.ZeroMemory(pin); }
            }

            foreach (byte[] invalid in new[]
            {
                "12345x"u8.ToArray(), "123456\r"u8.ToArray(), "123456\n\n"u8.ToArray(),
                new byte[65536], new byte[] { 0xEF, 0xBB, 0xBF, 49, 50, 51, 52, 53, 54 }
            })
            {
                await File.WriteAllBytesAsync(path, invalid).ConfigureAwait(false);
                await ExpectAsync<InvalidDataException>(() =>
                    PinInput.WaitAsync(path, TimeSpan.FromSeconds(2), CancellationToken.None)).ConfigureAwait(false);
                if (File.Exists(path)) throw new InvalidOperationException("Invalid PIN file was not consumed.");
            }

            await ExpectAsync<TimeoutException>(() =>
                PinInput.WaitAsync(path, TimeSpan.FromMilliseconds(30), CancellationToken.None)).ConfigureAwait(false);
            using var cancellation = new CancellationTokenSource();
            Task<byte[]> cancelled = PinInput.WaitAsync(path, TimeSpan.FromSeconds(5), cancellation.Token);
            cancellation.Cancel();
            await ExpectAsync<OperationCanceledException>(() => cancelled).ConfigureAwait(false);

            await File.WriteAllTextAsync(path, "654321").ConfigureAwait(false);
            Task<byte[]> delayed;
            using (var producer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                delayed = PinInput.WaitAsync(path, TimeSpan.FromSeconds(5), CancellationToken.None);
                await Task.Delay(200).ConfigureAwait(false);
                if (delayed.IsCompleted)
                    throw new InvalidOperationException("PIN reader did not wait for exclusive producer handle.");
            }
            byte[] delayedPin = await delayed.ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(delayedPin);
            if (File.Exists(path)) throw new InvalidOperationException("Delayed PIN file was not consumed.");
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(staging)) File.Delete(staging);
            Directory.Delete(directory, recursive: false);
        }
    }

    private static async Task ExpectAsync<TException>(Func<Task<byte[]>> action) where TException : Exception
    {
        try
        {
            byte[] unexpected = await action().ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(unexpected);
        }
        catch (TException)
        {
            return;
        }
        throw new InvalidOperationException("PIN input accepted an invalid test scenario.");
    }
}
