using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace HwCommShare.Independent;

public sealed record RfcommReadStatistics(long Invocations,int OutstandingRequests,int MaximumOutstandingRequests);

public sealed record RfcommWriteStatistics(long CompletedFrames, long CompletedFrameBytes,
    long NativeSendCalls, long NativeSendBytes);

/// <summary>Frame IO contract; routed readers must not cancel or dispose their physical owner.</summary>
public interface ISessionProbeTransport
{
    Task WriteFrameAsync(ConnectionFrame frame,TimeSpan timeout,CancellationToken cancellationToken=default);
    Task<ConnectionFrame> ReadFrameAsync(TimeSpan timeout,CancellationToken cancellationToken=default);
    RfcommWriteStatistics GetWriteStatistics();
}

/// <summary>Physical BR transport for authentication and its single session reader.</summary>
public interface IBrSessionTransport : ISessionProbeTransport
{
    ulong? LocalBluetoothAddress { get; }
    RfcommReadStatistics GetReadStatistics();
    Task<ConnectionFrame> ReadSessionFrameAsync(TimeSpan frameTimeout, CancellationToken cancellationToken);
}

/// <summary>A single owned RFCOMM stream, using only Windows Winsock.</summary>
public sealed class WindowsRfcommTransport : IDisposable, IBrSessionTransport
{
    private readonly BluetoothSocketHandle socket;
    private readonly SemaphoreSlim readGate = new(1, 1);
    private readonly SemaphoreSlim writeGate = new(1, 1);
    private int disposed;
    private long completedFrames, completedFrameBytes, nativeSendCalls, nativeSendBytes, readInvocations;
    private int outstandingReads,maximumOutstandingReads;

    internal WindowsRfcommTransport(BluetoothSocketHandle socket, bool usedPreferredChannel = false)
    {
        this.socket = socket;
        UsedPreferredChannel = usedPreferredChannel;
    }

    public bool UsedPreferredChannel { get; }

    public uint? RemoteChannel
    {
        get
        {
            if (Volatile.Read(ref disposed) != 0) return null;
            int length = Marshal.SizeOf<BluetoothAddress>();
            try
            {
                if (NativeSockets.getpeername(socket, out BluetoothAddress peer, ref length) != 0 ||
                    length != Marshal.SizeOf<BluetoothAddress>() || peer.Family != 32 ||
                    peer.Port is < 1 or > 30)
                    return null;
                return peer.Port;
            }
            catch (ObjectDisposedException) { return null; }
        }
    }

    public RfcommReadStatistics GetReadStatistics()=>new(Interlocked.Read(ref readInvocations),Volatile.Read(ref outstandingReads),Volatile.Read(ref maximumOutstandingReads));

    // Metadata only: bytes accepted by Winsock are not proof of delivery to the peer.
    public RfcommWriteStatistics GetWriteStatistics() => new(Interlocked.Read(ref completedFrames),
        Interlocked.Read(ref completedFrameBytes), Interlocked.Read(ref nativeSendCalls), Interlocked.Read(ref nativeSendBytes));

    /// <summary>
    /// Actual local radio address assigned to this connected socket, if Windows exposes it.
    /// Lazy read-only getsockname query; no enumeration, binding or identity changes.
    /// A caller may use it in its own encrypted NodeInfo, but must not log the raw address.
    /// </summary>
    public ulong? LocalBluetoothAddress
    {
        get
        {
            if (Volatile.Read(ref disposed) != 0) return null;
            int length = Marshal.SizeOf<BluetoothAddress>();
            try
            {
                if (NativeSockets.getsockname(socket, out BluetoothAddress local, ref length) != 0 ||
                    length != Marshal.SizeOf<BluetoothAddress>() || local.Family != 32 ||
                    local.Address == 0 || local.Address > 0xFFFFFFFFFFFF)
                    return null;
                return local.Address;
            }
            catch (ObjectDisposedException) { return null; }
        }
    }

    // A service GUID with port zero asks Windows to resolve its RFCOMM channel through SDP.
    // When preferredChannel (1..30) is supplied, try direct channel connection first to skip SDP,
    // falling back immediately to SDP if the channel fails or times out.
    public static async Task<WindowsRfcommTransport> ConnectAsync(ulong address, Guid serviceId,
        TimeSpan timeout, CancellationToken cancellationToken = default, uint preferredChannel = 0)
    {
        if (address == 0 || address > 0xFFFFFFFFFFFF)
            throw new ArgumentOutOfRangeException(nameof(address));
        if (serviceId == Guid.Empty) throw new ArgumentException("A service ID is required.", nameof(serviceId));
        ValidateTimeout(timeout);
        NativeSockets.Initialize();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        if (preferredChannel is >= 1 and <= 30)
        {
            var directBudget = timeout < TimeSpan.FromMilliseconds(2200) ? timeout : TimeSpan.FromMilliseconds(2200);
            using var directLimit = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            directLimit.CancelAfter(directBudget);
            try
            {
                return await Task.Run(() => Connect(address, Guid.Empty, preferredChannel, directLimit.Token), directLimit.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (!cancellationToken.IsCancellationRequested && !deadline.IsCancellationRequested &&
                error is SocketException or OperationCanceledException or TimeoutException)
            {
                // Fall back to standard SDP resolution below.
            }
        }
        try
        {
            return await Task.Run(() => Connect(address, serviceId, 0, deadline.Token), deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("RFCOMM connection timed out.");
        }
    }

    private static WindowsRfcommTransport Connect(ulong address, Guid serviceId, uint port, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var owned = new BluetoothSocketHandle(NativeSockets.socket(32, 1, 3));
        try
        {
            if (owned.IsInvalid) throw new SocketException(NativeSockets.WSAGetLastError());
            uint enabled = 1;
            if (NativeSockets.ioctlsocket(owned, 0x8004667E, ref enabled) != 0)
                throw new SocketException(NativeSockets.WSAGetLastError());
            var target = new BluetoothAddress { Family = 32, Address = address, Service = serviceId, Port = port };
            int result = NativeSockets.connect(owned, ref target, Marshal.SizeOf<BluetoothAddress>());
            if (result != 0)
            {
                int error = NativeSockets.WSAGetLastError();
                if (error != 10035 && error != 10036 && error != 10037) throw new SocketException(error);
                while (!NativeSockets.WaitReady(owned, true, cancellationToken)) { }
                int socketError = 0;
                int size = sizeof(int);
                if (NativeSockets.getsockopt(owned, 0xFFFF, 0x1007, ref socketError, ref size) != 0)
                    throw new SocketException(NativeSockets.WSAGetLastError());
                if (socketError != 0) throw new SocketException(socketError);
            }
            cancellationToken.ThrowIfCancellationRequested();
            return new WindowsRfcommTransport(owned, usedPreferredChannel: port != 0);
        }
        catch { owned.Dispose(); throw; }
    }

    public Task WriteFrameAsync(ConnectionFrame frame, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        byte[] packet = SoftBusFrames.Encode(frame);
        return RunOperationAsync(writeGate, timeout, cancellationToken, token =>
        {
            Transfer(packet, true, token);
            Interlocked.Increment(ref completedFrames);
            Interlocked.Add(ref completedFrameBytes, packet.Length);
            return true;
        });
    }

    public Task<ConnectionFrame> ReadFrameAsync(TimeSpan timeout, CancellationToken cancellationToken = default) =>
        ReadFrameCoreAsync(timeout, false, cancellationToken);

    public Task<ConnectionFrame> ReadSessionFrameAsync(TimeSpan frameTimeout, CancellationToken cancellationToken) =>
        ReadFrameCoreAsync(frameTimeout, true, cancellationToken);

    private async Task<ConnectionFrame> ReadFrameCoreAsync(TimeSpan timeout, bool allowIdle, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref readInvocations);int current=Interlocked.Increment(ref outstandingReads);
        int observed;
        do{observed=Volatile.Read(ref maximumOutstandingReads);if(observed>=current)break;}
        while(Interlocked.CompareExchange(ref maximumOutstandingReads,current,observed)!=observed);
        try{return await RunOperationAsync(readGate, timeout, cancellationToken, token =>
        {
            byte[] header = new byte[SoftBusFrames.HeaderLength];
            using var frameDeadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            Transfer(header, false, frameDeadline.Token, allowIdle ? () => frameDeadline.CancelAfter(timeout) : null);
            int length = SoftBusFrames.ReadConnectionLength(header);
            byte[] packet = new byte[checked(SoftBusFrames.HeaderLength + length)];
            header.CopyTo(packet, 0);
            byte[] payload = new byte[length];
            Transfer(payload, false, frameDeadline.Token);
            payload.CopyTo(packet, header.Length);
            return SoftBusFrames.DecodeConnection(packet);
        }, allowIdle);}
        finally{Interlocked.Decrement(ref outstandingReads);}
    }

    private async Task<T> RunOperationAsync<T>(SemaphoreSlim gate, TimeSpan timeout, CancellationToken cancellationToken,
        Func<CancellationToken, T> action, bool allowIdle = false)
    {
        ValidateTimeout(timeout);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (!allowIdle) deadline.CancelAfter(timeout);
        bool acquired = false;
        bool retained = false;
        try
        {
            await gate.WaitAsync(deadline.Token).ConfigureAwait(false);
            acquired = true;
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            socket.DangerousAddRef(ref retained);
            return await Task.Run(() => action(deadline.Token), deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            if (acquired) Dispose();
            throw new TimeoutException("RFCOMM frame operation timed out.");
        }
        catch
        {
            // A partial frame cannot safely be retried on the same byte stream.
            if (acquired) Dispose();
            throw;
        }
        finally
        {
            if (retained) socket.DangerousRelease();
            if (acquired) gate.Release();
        }
    }

    private void Transfer(byte[] bytes, bool writing, CancellationToken cancellationToken, Action? onFirstByte = null)
    {
        if (bytes.Length == 0) return;
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            int offset = 0;
            while (offset < bytes.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
                if (!NativeSockets.WaitReady(socket, writing, cancellationToken)) continue;
                IntPtr pointer = IntPtr.Add(pinned.AddrOfPinnedObject(), offset);
                int count = writing
                    ? NativeSockets.send(socket, pointer, bytes.Length - offset, 0)
                    : NativeSockets.recv(socket, pointer, bytes.Length - offset, 0);
                if (writing)
                {
                    Interlocked.Increment(ref nativeSendCalls);
                    if (count > 0) Interlocked.Add(ref nativeSendBytes, count);
                }
                if (count == 0) throw new EndOfStreamException("The RFCOMM peer closed its stream.");
                if (count < 0)
                {
                    int error = NativeSockets.WSAGetLastError();
                    if (error == 10035) continue;
                    throw new SocketException(error);
                }
                if (offset == 0) onFirstByte?.Invoke();
                offset += count;
            }
        }
        finally { pinned.Free(); }
    }

    private static void ValidateTimeout(TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(timeout), "Use a positive timeout of at most five minutes.");
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0) socket.Dispose();
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct BluetoothAddress
    {
        public ushort Family;
        public ulong Address;
        public Guid Service;
        public uint Port;
    }
}

internal sealed class BluetoothSocketHandle : SafeHandleMinusOneIsInvalid
{
    internal BluetoothSocketHandle(IntPtr value) : base(true) => SetHandle(value);
    protected override bool ReleaseHandle() => NativeSockets.closesocket(handle) == 0;
}

internal static class NativeSockets
{
    private static readonly Lazy<bool> Startup = new(StartWinsock);
    internal static void Initialize() => _ = Startup.Value;

    private static bool StartWinsock()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows Bluetooth is required.");
        IntPtr data = Marshal.AllocHGlobal(512);
        try
        {
            int result = WSAStartup(0x0202, data);
            if (result != 0) throw new SocketException(result);
            return true;
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    internal static bool WaitReady(BluetoothSocketHandle socket, bool writing, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int offset = IntPtr.Size;
        int bytes = offset + 64 * IntPtr.Size;
        IntPtr readySet = Marshal.AllocHGlobal(bytes);
        IntPtr errorSet = Marshal.AllocHGlobal(bytes);
        bool retained = false;
        try
        {
            socket.DangerousAddRef(ref retained);
            Marshal.WriteInt32(readySet, 1);
            Marshal.WriteIntPtr(readySet, offset, socket.DangerousGetHandle());
            Marshal.WriteInt32(errorSet, 1);
            Marshal.WriteIntPtr(errorSet, offset, socket.DangerousGetHandle());
            var wait = new TimeValue { Seconds = 0, Microseconds = 100000 };
            int result = select(0, writing ? IntPtr.Zero : readySet, writing ? readySet : IntPtr.Zero, errorSet, ref wait);
            if (result < 0) throw new SocketException(WSAGetLastError());
            return result > 0;
        }
        finally
        {
            if (retained) socket.DangerousRelease();
            Marshal.FreeHGlobal(readySet);
            Marshal.FreeHGlobal(errorSet);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TimeValue { internal int Seconds; internal int Microseconds; }

    [DllImport("ws2_32.dll")] private static extern int WSAStartup(ushort version, IntPtr data);
    [DllImport("ws2_32.dll")] internal static extern int WSAGetLastError();
    [DllImport("ws2_32.dll")] internal static extern IntPtr socket(int family, int type, int protocol);
    [DllImport("ws2_32.dll")] internal static extern int closesocket(IntPtr socket);
    [DllImport("ws2_32.dll")] internal static extern int ioctlsocket(BluetoothSocketHandle socket, uint command, ref uint argument);
    [DllImport("ws2_32.dll")] internal static extern int connect(BluetoothSocketHandle socket, ref WindowsRfcommTransport.BluetoothAddress address, int length);
    [DllImport("ws2_32.dll")] internal static extern int getsockopt(BluetoothSocketHandle socket, int level, int name, ref int value, ref int length);
    [DllImport("ws2_32.dll")] internal static extern int getsockname(BluetoothSocketHandle socket, out WindowsRfcommTransport.BluetoothAddress address, ref int length);
    [DllImport("ws2_32.dll")] internal static extern int getpeername(BluetoothSocketHandle socket, out WindowsRfcommTransport.BluetoothAddress address, ref int length);
    [DllImport("ws2_32.dll")] internal static extern int recv(BluetoothSocketHandle socket, IntPtr buffer, int length, int flags);
    [DllImport("ws2_32.dll")] internal static extern int send(BluetoothSocketHandle socket, IntPtr buffer, int length, int flags);
    [DllImport("ws2_32.dll")] private static extern int select(int ignored, IntPtr read, IntPtr write, IntPtr error, ref TimeValue timeout);
}
