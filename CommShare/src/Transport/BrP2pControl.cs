using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>Module 15 on one authenticated BR connection. Only the BR dispatcher reads and writes it.</summary>
public sealed class BrP2pControl(ISessionProbeTransport transport, ReadOnlyMemory<byte> key, long authSequence)
{
    private readonly object gate = new();
    private OwnedP2pLinkLease? activeLink;
    private long sequence = 1000, transfer;

    public Task QueryInterfaceAsync(CancellationToken token) =>
        transport.WriteFrameAsync(WifiDirectNegotiation.CreateInterfaceRequest(key.Span, authSequence, sequence += 2, transfer++),
            TimeSpan.FromSeconds(3), token);

    public async Task SendAsync(byte[] json, CancellationToken token)
    {
        try
        {
            var frame = WifiDirectNegotiation.CreateControl(key.Span, authSequence, sequence += 2, transfer++, json);
            await transport.WriteFrameAsync(frame, TimeSpan.FromSeconds(3), token);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    // Only expose the link while the authenticated TCP continuation owns it. A BR request
    // cannot create a link or keep its peer context alive after the continuation exits.
    public async Task<T> WithLinkAsync<T>(P2pAuthenticatedContext peer, string localMac, Func<bool> linkAlive,
        Func<OwnedP2pLinkLease, Task<T>> run)
    {
        using var link = new OwnedP2pLinkLease(peer, localMac, linkAlive);
        lock (gate)
        {
            if (activeLink is not null) throw new InvalidOperationException("A P2P link is already active.");
            activeLink = link;
        }
        try { return await run(link); }
        finally { lock (gate) activeLink = null; }
    }

    // Return the unconsumed negotiation payload to the caller, which owns clearing it.
    public async Task<(int Command, int? Result, byte[] Json)?> ReceiveAsync(
        ConnectionFrame frame, Action<object> record, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        byte[] plain = WifiDirectNegotiation.Decrypt(frame, key.Span, authSequence);
        bool consumed = true;
        try
        {
            if (plain.Length == 0) throw new InvalidDataException("Empty BR link-control message.");
            using var document = JsonDocument.Parse(plain.AsMemory(0, plain[^1] == 0 ? plain.Length - 1 : plain.Length));
            var root = document.RootElement;
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var field in root.EnumerateObject())
                if (!names.Add(field.Name)) throw new InvalidDataException("Duplicate BR link-control field.");
            int command = root.GetProperty("KEY_COMMAND_TYPE").GetInt32();
            int? result = root.TryGetProperty("KEY_RESULT", out var r) ? r.GetInt32() : null;
            record(new { kind = "P2pControlReceived", command, result });
            if (command is not (12 or 5))
            {
                consumed = false;
                return (command, result, plain);
            }

            byte[]? reply = null;
            bool accepted;
            lock (gate)
            {
                accepted = activeLink is not null && activeLink.TryHandle(root, out reply);
            }
            if (!accepted)
            {
                record(new { kind = "BrLinkRequestIgnored", command });
                return null;
            }
            if (reply is not null) await SendAsync(reply, token);
            record(new { kind = "OwnedGroupLeaseUpdated", transport = "BR", command, remoteUseRetained = command == 12 });
            return null;
        }
        finally { if (consumed) CryptographicOperations.ZeroMemory(plain); }
    }
}
