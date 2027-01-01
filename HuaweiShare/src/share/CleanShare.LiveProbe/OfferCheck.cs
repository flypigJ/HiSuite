using System.Security.Cryptography;
using System.Text.Json;
using NearbyShare;
using Windows.Devices.Bluetooth;

namespace CleanShare.LiveProbe;

// Observe the channel offer before starting a Wi-Fi group. This check always
// declines the request. It never publishes a password, opens TCP or accepts files.
internal static class OfferCheck
{
    internal static async Task<int> RunAsync(string name, bool intel, string? events = null)
    {
        using var instance = new Mutex(false, @"Local\CleanShareLocal.LiveProbe.Receiver", out bool created);
        if (!created) return 1;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(240));
        try
        {
            using var log = events == null ? null : new StreamWriter(new FileStream(events, FileMode.CreateNew,
                FileAccess.Write, FileShare.Read)) { AutoFlush = true };
            void Record(string kind, object data)
            {
                string entry = JsonSerializer.Serialize(new { time = DateTimeOffset.UtcNow, kind, data });
                Console.WriteLine(entry);
                log?.WriteLine(entry);
            }
            byte[] response = ShareAdvertisement.ScanResponsePayload(name);
            var radio = await BluetoothAdapter.GetDefaultAsync() ?? throw new IOException("未找到蓝牙适配器。");
            byte[] address = Convert.FromHexString(radio.BluetoothAddress.ToString("X12"));
            using var identity = RSA.Create(2048);
            using var responder = new KeyResponder(identity, address);
            await using var gatt = new GattTransport();
            using var legacy = intel ? null : new ShareBeaconSet(address, identity.ExportSubjectPublicKeyInfo(), name);
            await using var extended = intel ? new IntelAdvertisement(true) : null;
            var result = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? selected = null;
            gatt.FrameReceived = async (connection, frame) =>
            {
                if (Interlocked.CompareExchange(ref selected, connection.Id, null) is string current &&
                    current != connection.Id) return;
                try
                {
                    if (frame.Type == 0)
                    {
                        foreach (var reply in responder.Handle(frame)) await gatt.SendAsync(connection, reply);
                        if (responder.Stage == KeyExchangeStage.ReadyForChannelNegotiation)
                            Record("handshake", new { characteristic = connection.WriteUuid.ToString()[4..8],
                                fields = responder.UnknownInitialFields.Select(f => new { f.Tag, f.Length }) });
                        return;
                    }
                    if (frame.Type != 4) throw new InvalidDataException("未收到通道请求。");
                    var resource = DataNegotiation.ReadResource(responder.DecryptChannel(frame));
                    if (resource.Command != 1) throw new InvalidDataException("未收到通道能力。");
                    var offer = DataNegotiation.DecodeRequest(resource.Body);
                    var p2p = offer.Capabilities.SingleOrDefault(f => f.Tag == 3);
                    var summary = p2p == null ? null : WifiAbility.ReadPublic(p2p.Value);
                    Record("channel-offer", new
                    {
                        offer.RequestedChannel,
                        channels = offer.Capabilities.Select(f => new { f.Tag, length = f.Value.Length }),
                        common = offer.CommonCapabilities?.Count, summary, layout = p2p == null ? null : Describe(p2p.Value)
                    });
                    byte[] refused = DataNegotiation.EncodeResponse(new(offer.RequestedChannel, 2, []));
                    await gatt.SendAsync(connection, responder.PackChannel(4, DataNegotiation.PackResource(2, refused)));
                    result.TrySetResult();
                }
                catch (Exception error) { result.TrySetException(error); }
            };
            await gatt.CreateAsync();
            gatt.Advertise(response);
            if (extended != null) await extended.StartAsync(address, identity.ExportSubjectPublicKeyInfo(), name);
            else legacy!.Start();
            var until = DateTimeOffset.UtcNow.AddSeconds(12);
            while (gatt.AdvertisementStatus != "Started" || legacy is { Started: false })
            {
                if (DateTimeOffset.UtcNow >= until) throw new IOException("发现广播未就绪。");
                await Task.Delay(100, timeout.Token);
            }
            Console.WriteLine($"通道检查 {name} 已就绪。本轮不接收文件。");
            Record("ready", new { name, intel });
            await result.Task.WaitAsync(timeout.Token);
            await Task.Delay(300);
            return 0;
        }
        catch (OperationCanceledException) { Console.Error.WriteLine("通道检查超时。"); return 3; }
        catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }

    // Log the shape of each EA field, never identity bytes or variable-width
    // identifier values. The fixed device-information block is opaque.
    private static List<object> Describe(byte[] bytes)
    {
        var result = new List<object>();
        int p = 0;
        while (p < bytes.Length)
        {
            uint tag = Protocol.ReadEa(bytes, ref p);
            int start = p;
            if (tag == 13) p += 14;
            else while (p < bytes.Length && (bytes[p++] & 128) == 0) { }
            int width = p - start;
            int? flag = tag < 13 && width == 1 && (bytes[start] & 127) < 8 ? bytes[start] & 127 : null;
            result.Add(new { tag, width, flag });
        }
        return result;
    }
}
