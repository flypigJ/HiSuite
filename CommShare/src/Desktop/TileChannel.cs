using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace CommShare.Desktop;

// Created on the tray UI thread. Async pipe continuations return to that thread
// so a click is checked against the current window state, never a cached frame.
internal sealed class TileChannel(Func<TileSnapshot> snapshot, Action<TileCommand> dispatch) : IDisposable
{
    private readonly CancellationTokenSource lifetime = new();

    internal async Task RunAsync()
    {
        var token = lifetime.Token;
        using var self = Process.GetCurrentProcess();
        int session = self.SessionId;
        string name = $"CommShareLocal.MobileData.v2.{session}";
        string shell = Path.Combine(Environment.SystemDirectory, "ShellHost.exe");
        var frame = new TileFrame();
        var request = new byte[1];
        byte[]? icons = null;
        while (!token.IsCancellationRequested)
        {
            try
            {
                using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 16, TileFrame.ArtSize);
                await pipe.WaitForConnectionAsync(token);
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid)) continue;
                using var peer = Process.GetProcessById(pid);
                if (peer.SessionId != session ||
                    !string.Equals(peer.MainModule?.FileName, shell, StringComparison.OrdinalIgnoreCase)) continue;
                while (!token.IsCancellationRequested)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(4000);
                    if (await pipe.ReadAsync(request, timeout.Token) != 1 || request[0] > (byte)TileCommand.Art ||
                        token.IsCancellationRequested || peer.HasExited) break;
                    if (request[0] == (byte)TileCommand.Art)
                    {
                        await pipe.WriteAsync(icons ??= TileFrame.IconSheet(), timeout.Token);
                        continue;
                    }
                    if (request[0] != 0 && ActivePanel(pid))
                    {
                        var command = snapshot().Resolve((TileCommand)request[0]);
                        if (command != TileCommand.Poll) dispatch(command);
                    }
                    await pipe.WriteAsync(frame.Render(snapshot()), timeout.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception
                or ArgumentException or InvalidOperationException or ExternalException or NotSupportedException)
            {
                if (!token.IsCancellationRequested) await Task.Delay(400);
            }
        }
    }

    private static bool ActivePanel(int pid)
    {
        nint window = GetForegroundWindow();
        var name = new StringBuilder(64);
        return window != 0 && GetWindowThreadProcessId(window, out int owner) != 0 && owner == pid &&
            GetClassName(window, name, name.Capacity) > 0 && name.ToString() == "ControlCenterWindow";
    }

    public void Dispose()
    {
        lifetime.Cancel();
        lifetime.Dispose();
    }

    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int pid);
    [DllImport("user32.dll")] private static extern nint GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(nint window, out int pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(nint window, StringBuilder name, int count);
}
