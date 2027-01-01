using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace CleanShare.Desktop;

internal sealed record DesktopCommandMessage(string Action, string[] Paths, string? Text = null);

internal sealed class SingleInstanceBridge : IDisposable
{
    private readonly string pipeName;
    private readonly CancellationTokenSource cts = new();
    private Task? serverTask;

    public static string DefaultPipeName()
    {
        string sid = WindowsIdentity.GetCurrent().User?.Value ?? "user";
        return "HuaweiShareLocal.Desktop.Cmd." + sid;
    }

    public SingleInstanceBridge(string? customPipeName = null)
    {
        pipeName = customPipeName ?? DefaultPipeName();
    }

    public void StartListening(Action<DesktopCommandMessage> onCommand)
    {
        serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var pipeSecurity = new PipeSecurity();
                    var userSid = WindowsIdentity.GetCurrent().User;
                    if (userSid != null)
                        pipeSecurity.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
                    using var server = userSid != null
                        ? NamedPipeServerStreamAcl.Create(
                            pipeName, PipeDirection.In, 4, PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous, 0, 0, pipeSecurity)
                        : new NamedPipeServerStream(
                            pipeName, PipeDirection.In, 4, PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await server.WaitForConnectionAsync(cts.Token);
                    using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                    string? line = await reader.ReadLineAsync(cts.Token);
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        var msg = JsonSerializer.Deserialize<DesktopCommandMessage>(line);
                        if (msg != null) onCommand(msg);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch { await Task.Delay(100, cts.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing); }
            }
        });
    }

    public static async Task<bool> TryForwardAsync(DesktopCommandMessage message, string? customPipeName = null, int timeoutMs = 1500)
    {
        string target = customPipeName ?? DefaultPipeName();
        try
        {
            using var client = new NamedPipeClientStream(".", target, PipeDirection.Out, PipeOptions.Asynchronous);
            await client.ConnectAsync(timeoutMs);
            using var writer = new StreamWriter(client, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
            await writer.WriteLineAsync(JsonSerializer.Serialize(message));
            await client.FlushAsync();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        cts.Cancel();
        try { serverTask?.Wait(500); } catch { }
        cts.Dispose();
    }
}
