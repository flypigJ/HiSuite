using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Rfcomm;
using Windows.Networking.Sockets;

namespace CommShare.Desktop;

internal readonly record struct SignalReading(int? Cellular, int? WifiDirectDbm, string? Radio = null)
{
    internal int? WifiBars => WifiDirectDbm switch
    {
        null or < -126 or >= 0 => null, >= -55 => 5, >= -65 => 4, >= -75 => 3, >= -85 => 2, _ => 1
    };
    internal int? Bars => (Cellular, WifiBars) switch
    {
        (int cell, int wifi) => Math.Min(cell, wifi),
        _ => Cellular ?? WifiBars
    };
}

internal sealed class PhoneSignal : IDisposable
{
    private readonly ulong address;
    private readonly Action? onChanged;
    private readonly CancellationTokenSource lifetime = new();
    private readonly object gate = new();
    private readonly Task cellular;
    private int? level;
    internal string CellularStatus { get; private set; } = "starting";
    private DateTimeOffset cellAt, radioAt;
    private string? radio;

    internal PhoneSignal(ulong address, Action? onChanged = null)
    {
        this.address = address;
        this.onChanged = onChanged;
        cellular = Task.Run(() => ReadPhoneAsync(lifetime.Token));
    }

    internal SignalReading Snapshot(int? wifiDirectDbm = null)
    {
        var now = DateTimeOffset.UtcNow;
        lock (gate) return new(now - cellAt < TimeSpan.FromSeconds(25) ? level : null, wifiDirectDbm,
            now - radioAt < TimeSpan.FromSeconds(25) ? radio : null);
    }

    internal bool RecordCellular(int? value, DateTimeOffset now)
    {
        // A missing indicator is not a reported zero. Do not erase the last
        // sample or extend its 25-second lifetime on an incomplete response.
        if (value is not (>= 0 and <= 5)) return false;
        lock (gate)
        {
            int? previous = now - cellAt < TimeSpan.FromSeconds(25) ? level : null;
            bool changed = previous != value;
            level = value;
            cellAt = now;
            return changed;
        }
    }

    internal static bool SupportsThreeWayCalling(string brsfReply) =>
        int.TryParse(brsfReply.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int features) &&
        (features & 1) != 0;

    private async Task ReadPhoneAsync(CancellationToken token)
    {
        var unavailable = new HashSet<string>();
        while (!token.IsCancellationRequested)
        {
            bool established = false;
            try
            {
                using var connect = CancellationTokenSource.CreateLinkedTokenSource(token);
                connect.CancelAfter(TimeSpan.FromSeconds(8));
                CellularStatus = "device";
                using var phone = await BluetoothDevice.FromBluetoothAddressAsync(address).AsTask(connect.Token);
                if (phone?.DeviceInformation.Pairing.IsPaired == true && phone.BluetoothAddress == address)
                {
                    var serviceId = RfcommServiceId.FromUuid(new Guid("0000111f-0000-1000-8000-00805f9b34fb"));
                    CellularStatus = "service";
                    var result = await phone.GetRfcommServicesForIdAsync(serviceId).AsTask(connect.Token);
                    try
                    {
                        if (result.Error == BluetoothError.Success && result.Services.Count == 1)
                        {
                            var service = result.Services[0];
                            using var socket = new StreamSocket();
                            CellularStatus = "connect";
                            await socket.ConnectAsync(service.ConnectionHostName, service.ConnectionServiceName,
                                SocketProtectionLevel.BluetoothEncryptionWithAuthentication).AsTask(connect.Token);
                            // bufferSize: 0 bypasses System.IO.BufferedStream so unwinding on a dead
                            // RFCOMM link never blocks synchronously inside BufferedStream.Dispose()->Flush().
                            var input = socket.InputStream.AsStreamForRead(0);
                            var output = socket.OutputStream.AsStreamForWrite(0);
                            CellularStatus = "features";
                            string brsf = await QueryAsync(input, output, "AT+BRSF=0", connect.Token, "+BRSF:");
                            CellularStatus = "indicators";
                            string schema = await QueryAsync(input, output, "AT+CIND=?", connect.Token);
                            int index = SignalIndex(schema);
                            if (index < 0) throw new InvalidDataException();
                            string initial = await QueryAsync(input, output, "AT+CIND?", connect.Token);
                            // Publish the actual reading even if later setup commands time out.
                            if (SignalValue(initial, index) is int firstValue)
                            {
                                established = true;
                                if (RecordCellular(firstValue, DateTimeOffset.UtcNow))
                                    onChanged?.Invoke();
                            }
                            await QueryAsync(input, output, "AT+CMER=3,0,0,1", connect.Token);
                            // HFP 1.7/1.8 §4.2.1: when AG advertises Three-Way Calling (bit 0),
                            // SLC initialization is incomplete until HF queries AT+CHLD=?.
                            if (SupportsThreeWayCalling(brsf))
                                await QueryAsync(input, output, "AT+CHLD=?", connect.Token, "+CHLD:");
                            var technology = new RadioQuery(unavailable);
                            while (true)
                            {
                                using var query = CancellationTokenSource.CreateLinkedTokenSource(token);
                                query.CancelAfter(TimeSpan.FromSeconds(4));
                                CellularStatus = "reading";
                                int? value = SignalValue(await QueryAsync(input, output, "AT+CIND?", query.Token), index);
                                established = true;
                                bool changed = RecordCellular(value, DateTimeOffset.UtcNow);
                                string? nextRadio = await technology.ReadAsync(input, output, query.Token);
                                lock (gate) { changed |= radio != nextRadio; radio = nextRadio; radioAt = DateTimeOffset.UtcNow; }
                                if (changed) onChanged?.Invoke();
                                await Task.Delay(15000, token);
                            }
                        }
                    }
                    finally { foreach (var service in result.Services) service.Dispose(); }
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or InvalidDataException or
                System.Runtime.InteropServices.COMException or UnauthorizedAccessException or InvalidOperationException or ArgumentException) { CellularStatus += "/" + ex.GetType().Name + "/" + ex.HResult.ToString("X8"); }
            lock (gate) radio = null;
            if (!token.IsCancellationRequested) await Task.Delay(established ? 5000 : 30000, token);
        }
    }

    internal static int SignalIndex(string schema)
    {
        var fields = Regex.Matches(schema, """\(\s*"([^"]+)"\s*,\s*\(([^()]*)\)\s*\)""");
        for (int i = 0; i < fields.Count; i++)
        {
            if (fields[i].Groups[1].Value.Equals("signal", StringComparison.OrdinalIgnoreCase) &&
                Regex.Replace(fields[i].Groups[2].Value, @"\s", "") is "0-5" or "0,1,2,3,4,5") return i;
        }
        return -1;
    }

    internal static int? SignalValue(string reply, int index)
    {
        string[] values = reply.Split(',');
        return index >= 0 && index < values.Length &&
            int.TryParse(values[index].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) && n is >= 0 and <= 5 ? n : null;
    }

    internal sealed class RadioQuery(HashSet<string> unavailable)
    {
        // Some phones report only the operator name in +COPS. Try the
        // read-only 5GS/EPS registration queries on that same connection.
        // Unsupported queries and timeouts are retired for this sharing session.
        private bool formatRequested;
        internal async Task<string?> ReadAsync(Stream input, Stream output, CancellationToken token)
        {
            async Task<string> Read(string command, string prefix)
            {
                if (!unavailable.Add(command)) return "";
                string reply = await QueryAsync(input, output, command, token, prefix);
                if (reply.Length > 0) unavailable.Remove(command);
                return reply;
            }
            // HFP requires long operator format before the first COPS read
            // on a new connection. Mode 3 sets the reply format only.
            if (!formatRequested && !unavailable.Contains("AT+COPS?") && unavailable.Add("AT+COPS=3,0"))
            {
                formatRequested = true;
                await QueryAsync(input, output, "AT+COPS=3,0", token, "+COPS:");
                unavailable.Remove("AT+COPS=3,0");
            }
            return ParseRadio(await Read("AT+COPS?", "+COPS:")) ??
                ParseRegistration(await Read("AT+C5GREG?", "+C5GREG:")) ??
                ParseRegistration(await Read("AT+CEREG?", "+CEREG:"));
        }
    }

    internal static string? ParseRegistration(string reply)
    {
        // TS 27.007 10.1.22 and 10.1.47. Only an explicit AcT while
        // registered at home or roaming counts. Do not retain cell identities.
        var fields = reply.Split(',', 6, StringSplitOptions.TrimEntries);
        if (fields.Length < 5 || fields[0] is not ("0" or "1" or "2" or "3" or "4" or "5") ||
            fields[1] is not ("1" or "5")) return null;
        return fields[4] switch
        {
            "7" or "9" or "10" => "4G",
            "11" or "13" => "5G",
            _ => null
        };
    }

    internal static string? ParseRadio(string reply)
    {
        // TS 27.007 +COPS read response. Operator names and signal levels do not identify a RAT.
        var match = Regex.Match(reply, """^\s*[0-4]\s*,\s*[0-2]\s*,\s*"[^"]*"\s*,\s*([0-9]{1,2})\s*$""");
        return match.Success ? match.Groups[1].Value switch
        {
            "0" or "1" or "3" or "8" => "2G",
            "2" or "4" or "5" or "6" => "3G",
            "7" or "9" or "10" => "4G",
            "11" or "12" or "13" => "5G",
            _ => null
        } : null;
    }

    internal static async Task<string> QueryAsync(Stream input, Stream output, string command, CancellationToken token, string prefix = "+CIND:")
    {
        await output.WriteAsync(Encoding.ASCII.GetBytes(command + "\r"), token);
        await output.FlushAsync(token);
        var line = new StringBuilder(64);
        string result = "";
        byte[] buffer = new byte[256];
        int totalRead = 0;
        while (totalRead < 4096)
        {
            int count = await input.ReadAsync(buffer, token);
            if (count <= 0) throw new EndOfStreamException();
            totalRead += count;
            for (int i = 0; i < count; i++)
            {
                byte b = buffer[i];
                if (b is not (10 or 13)) { line.Append((char)b); continue; }
                string value = line.ToString().Trim();
                line.Clear();
                if (value == "OK") return result;
                if (value == "ERROR" || value.StartsWith("+CME ERROR", StringComparison.Ordinal))
                {
                    if (command is "AT+COPS=3,0" or "AT+COPS?" or "AT+C5GREG?" or "AT+CEREG?" or "AT+CHLD=?") return "";
                    throw new InvalidDataException();
                }
                if (value.StartsWith(prefix, StringComparison.Ordinal)) result = value[prefix.Length..].Trim();
            }
        }
        throw new InvalidDataException();
    }

    public void Dispose()
    {
        lifetime.Cancel();
        _ = cellular.ContinueWith(t => { _ = t.Exception; lifetime.Dispose(); }, TaskScheduler.Default);
    }
}
