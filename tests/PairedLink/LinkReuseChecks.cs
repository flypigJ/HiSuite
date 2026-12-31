using System.Security.Cryptography;
using System.Text.Json;
using HwCommShare.Independent;

internal static class LinkReuseChecks
{
    private const string LocalMac = "02:00:00:00:00:01";
    private const string PeerMac = "02:00:00:00:00:02";
    private const long BrSequence = 42;

    // The TCP context comes from the loopback authentication exchange, not from the BR test key.
    internal static async Task RunAsync(P2pAuthenticatedContext peer, CancellationToken token)
    {
        var radio = new TestRadio();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var control = new BrP2pControl(radio, key, BrSequence);
        long incoming = 1;
        Task<(int Command, int? Result, byte[] Json)?> Receive(byte[] json)
        {
            var encrypted = SoftBusSessionCipher.Encrypt(key, BrSequence, json);
            var header = new AuthenticationFrame(WifiDirectNegotiation.ConnectionDataType, 15, incoming, 0, encrypted);
            var frame = new ConnectionFrame(14, incoming, 3, SoftBusFrames.EncodeAuthentication(header));
            incoming += 2;
            return control.ReceiveAsync(frame, _ => { }, token);
        }
        Task<(int Command, int? Result, byte[] Json)?> Request(int command, string mac = PeerMac) =>
            Receive(JsonSerializer.SerializeToUtf8Bytes(new { KEY_COMMAND_TYPE = command, KEY_MAC = mac }));

        await control.QueryInterfaceAsync(token);
        var query = radio.Sent.Dequeue();
        if (await Request(12) is not null || radio.Sent.Count != 0)
            throw new Exception("A BR request acquired a link before admission.");
        byte[] joined = "{\"KEY_COMMAND_TYPE\":9,\"KEY_RESULT\":0}\0"u8.ToArray();
        if (await Receive(joined) is not (9, 0, var returned) || !returned.SequenceEqual(joined))
            throw new Exception("The join confirmation was consumed by the reuse handler.");
        if (await Receive("{\"KEY_COMMAND_TYPE\":9,\"KEY_RESULT\":-425917450}"u8.ToArray()) is not (9, -425917450, _))
            throw new Exception("The phone's Wi-Fi Direct rejection was lost.");

        bool alive = true;
        await control.WithLinkAsync(peer, LocalMac, () => alive, async lease =>
        {
            for (int i = 1; i <= 2; i++)
            {
                if (await Request(12) is not null || !lease.RemoteUseRetained || radio.Sent.Count != 1)
                    throw new Exception("Expected one BR response on the owned TCP link.");
                var reply = radio.Sent.Dequeue();
                var inner = SoftBusFrames.DecodeAuthentication(reply.Payload);
                if (reply.Module != 14 || reply.Flag != 3 || reply.Sequence != query.Sequence + 2 * i ||
                    inner.Module != 15 || inner.Flag != 0 || inner.Sequence != i ||
                    inner.DataType != WifiDirectNegotiation.ConnectionDataType)
                    throw new Exception("Reuse response did not follow the BR control sequence.");
                using var doc = JsonDocument.Parse(SoftBusSessionCipher.Decrypt(key, BrSequence, inner.Payload));
                var result = doc.RootElement;
                if (result.GetProperty("KEY_COMMAND_TYPE").GetInt32() != 19 ||
                    result.GetProperty("KEY_RESULT").GetInt32() != 0 || result.GetProperty("KEY_MAC").GetString() != LocalMac)
                    throw new Exception("Incorrect BR reuse response.");
            }
            if (await Request(5, LocalMac) is not null || !lease.RemoteUseRetained)
                throw new Exception("Wrong peer changed the link.");
            await Request(5);
            await Request(5);
            if (lease.RemoteUseRetained || radio.Sent.Count != 0)
                throw new Exception("Disconnect retained a link or sent an unexpected reply.");
            if (await Request(12, LocalMac) is not null || lease.RemoteUseRetained)
                throw new Exception("Wrong peer reused a link.");
            try
            {
                await Receive("{\"KEY_COMMAND_TYPE\":5,\"KEY_COMMAND_TYPE\":12,\"KEY_MAC\":\"02:00:00:00:00:02\"}"u8.ToArray());
                throw new Exception("Ambiguous control accepted.");
            }
            catch (InvalidDataException) { }
            alive = false;
            if (await Request(12) is not null || radio.Sent.Count != 0)
                throw new Exception("Stopped link reused.");
            return true;
        });
        alive = true;
        if (await Request(12) is not null || radio.Sent.Count != 0)
            throw new Exception("A stale or invalid request received a BR response.");
        Console.WriteLine("Authenticated BR reuse and release checks passed");
    }

    private sealed class TestRadio : ISessionProbeTransport
    {
        internal Queue<ConnectionFrame> Sent { get; } = new();
        public Task WriteFrameAsync(ConnectionFrame frame, TimeSpan timeout, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Sent.Enqueue(SoftBusFrames.DecodeConnection(SoftBusFrames.Encode(frame)));
            return Task.CompletedTask;
        }
        public Task<ConnectionFrame> ReadFrameAsync(TimeSpan timeout, CancellationToken cancellationToken) =>
            throw new Exception("The dispatcher must remain the only reader.");
        public RfcommWriteStatistics GetWriteStatistics() => throw new NotSupportedException();
    }
}
