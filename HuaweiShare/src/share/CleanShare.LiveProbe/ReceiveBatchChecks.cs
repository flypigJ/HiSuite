using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using CleanShare.DFile;
using CleanShare.Dtcp;
using NearbyShare;

namespace CleanShare.LiveProbe;

internal static class ReceiveBatchChecks
{
    private enum Scenario { Decline, Substitution, InvalidOffset, CancelDuringData, Cancel, Accept }

    public static async Task RunAsync(string root, CancellationToken token)
    {
        string inbox = Directory.CreateDirectory(Path.Combine(root, "inbox")).FullName;
        string existing = Path.Combine(inbox, "file_001_测试.txt");
        await File.WriteAllTextAsync(existing, "existing", token);
        foreach (var scenario in Enum.GetValues<Scenario>())
        {
            await RunScenarioAsync(scenario, inbox, token);
            if (Directory.GetDirectories(inbox).Length != (scenario == Scenario.Accept ? 1 : 0)
                || await File.ReadAllTextAsync(existing, token) != "existing")
                throw new InvalidDataException("接收目录被覆盖或残留未提交批次。");
            Console.WriteLine($"[PASS] DTCP + DFile TCP: {scenario}");
        }
    }

    private static async Task RunScenarioAsync(Scenario scenario, string inbox, CancellationToken token)
    {
        var ip = IPAddress.Loopback;
        using var listener = new TcpListener(ip, 0);
        listener.Start();
        using var phone = new TcpClient();
        await phone.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var pc = await listener.AcceptTcpClientAsync(token);
        var client = new DtcpCommandStream(phone.GetStream());
        var server = new DtcpCommandStream(pc.GetStream());
        var preview = new DtcpFilePreview("", "", "", "", "", 3,
            [new("text/plain", "/lab/测试.txt", "text/plain", 3, ""), new("empty", "/lab/empty", "", 0, "")]);
        using var stream = new MemoryStream([..new byte[12], ..DtcpPreview.WriteFileBody(preview)]);
        using var data = new DtcpWire(stream);
        var offer = await data.ReadFileOfferAsync(token);
        var transfer = ReceiveBatch.RunAsync(server, offer.Preview, ip, ip, inbox,
            (items, _) => Task.FromResult(items[0] == new OfferedFile("测试.txt", 3) && scenario != Scenario.Decline),
            (_, _) => { }, token);

        async Task ExpectAsync(string expected)
        {
            if (await client.ReadRequiredLineAsync(token) != expected)
                throw new InvalidDataException($"未收到预期控制命令 {expected}。");
        }

        async Task ExpectFailureAsync()
        {
            try { await transfer; }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException($"错误提交了 {scenario}。");
        }

        await ExpectAsync("previewOK");
        if (scenario == Scenario.Decline)
        {
            await ExpectAsync("reject");
            if ((await transfer).Count != 0) throw new InvalidOperationException("拒收后仍有文件。");
            return;
        }
        await ExpectAsync("confirm");
        await client.WriteLineAsync("dfileCreateSocketServerReq", token);
        var portLine = await client.ReadRequiredLineAsync(token);
        if (!portLine.StartsWith("Negotiate#", StringComparison.Ordinal)) throw new InvalidDataException();
        await ExpectAsync("DfileStartServerOk");
        using var payload = new TcpClient();
        await payload.ConnectAsync(ip, int.Parse(portLine["Negotiate#".Length..]), token);
        var wire = payload.GetStream();
        async Task ExpectFrameAsync(DFileFrameType type)
        {
            byte[] header = new byte[8];
            await wire.ReadExactlyAsync(header, token);
            if (header[0] != (byte)type) throw new InvalidDataException($"未收到 {type}。");
            await wire.ReadExactlyAsync(new byte[BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6))], token);
        }

        string name = scenario == Scenario.Substitution ? "other.txt" : "测试.txt";
        await wire.WriteAsync(DFileFrameCodec.EncodeFileHeaderFrame(0, 1, [new(2, 0, "empty"), new(1, 3, name)]), token);
        if (scenario == Scenario.Substitution) { await ExpectFailureAsync(); return; }
        await ExpectFrameAsync(DFileFrameType.FileHeaderConfirm);
        if (scenario == Scenario.CancelDuringData)
        {
            await client.WriteLineAsync("cancel", token);
            await ExpectAsync("cancelOK");
            await ExpectFailureAsync();
            return;
        }
        uint index = scenario == Scenario.InvalidOffset ? uint.MaxValue : 0;
        byte[] frame = DFileFrameCodec.EncodeFileDataFrame(DFileDataFlags.LastOrSingleChunk, 0, 1, 1, index, "abc"u8);
        await wire.WriteAsync(frame.AsMemory(0, 3), token);
        if (scenario == Scenario.Accept) await Task.Delay(300, token);
        await wire.WriteAsync(frame.AsMemory(3), token);
        if (scenario == Scenario.InvalidOffset) { await ExpectFailureAsync(); return; }
        await ExpectFrameAsync(DFileFrameType.FileTransferDone);
        await wire.WriteAsync(DFileFrameCodec.EncodeFileIdListFrame(DFileFrameType.FileTransferDoneAck, 0, 1, [1, 2]), token);
        if (scenario == Scenario.Cancel)
        {
            await client.WriteLineAsync("cancel", token);
            await ExpectAsync("cancelOK");
            await ExpectFailureAsync();
            return;
        }
        await client.WriteLineAsync("DfilePercent#100", token);
        await client.WriteLineAsync("DfileFinishOk", token);
        var saved = await transfer;
        if (saved.Count != 2 || await File.ReadAllTextAsync(Path.Combine(inbox, saved[0].SavedFileName), token) != "abc"
            || new FileInfo(Path.Combine(inbox, saved[1].SavedFileName)).Length != 0)
            throw new InvalidDataException("接收内容与清单不匹配。");
    }
}
