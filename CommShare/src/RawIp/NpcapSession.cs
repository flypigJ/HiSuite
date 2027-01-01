using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace HwCommShare.RawIp;

internal sealed class WifiDirectDisconnectedException(string message) : IOException(message);

public sealed class NpcapSession : IDisposable
{
    private readonly CaptureHandle handle;
    private string currentFilter = "";
    public int LinkType { get; }
    public int ActivationWarning { get; }
    internal IntPtr ReadEvent => Native.pcap_getevent(handle);
    private NpcapSession(CaptureHandle handle, int warning)
    { this.handle = handle; ActivationWarning = warning; LinkType = Native.pcap_datalink(handle); }

    public static IReadOnlyList<string> Devices()
    {
        RequireInstalled();
        var error = new byte[256];
        if (Native.pcap_findalldevs(out var devices, error) != 0) throw new IOException(Text(error));
        try
        {
            var names = new List<string>();
            for (var next = devices; next != IntPtr.Zero;)
            {
                if (names.Count >= 1024) throw new IOException("Npcap device enumeration exceeded its bound.");
                var entry = Marshal.PtrToStructure<Device>(next);
                names.Add(Marshal.PtrToStringAnsi(entry.Name) ?? throw new IOException("Npcap returned a device without a name."));
                next = entry.Next;
            }
            return names;
        }
        finally { Native.pcap_freealldevs(devices); }
    }

    public static void RequireInstalled()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) throw new PlatformNotSupportedException("Npcap probe requires Windows x64.");
        Native.Initialize();
    }

    public static NpcapSession Open(Guid interfaceId, string filter, bool skipDeviceEnumeration = false)
    {
        RequireInstalled();
        string name = "\\Device\\NPF_" + interfaceId.ToString("B").ToUpperInvariant();
        if (!skipDeviceEnumeration && !Devices().Contains(name, StringComparer.OrdinalIgnoreCase))
            throw new NotSupportedException("Npcap does not enumerate the current owned GO interface.");
        var error = new byte[256];
        var capture = new CaptureHandle(Native.pcap_create(name, error));
        if (capture.IsInvalid) { capture.Dispose(); throw new IOException(Text(error)); }
        try
        {
            Check(Native.pcap_set_snaplen(capture, 2048), capture);
            Check(Native.pcap_set_promisc(capture, 0), capture);
            Check(Native.pcap_set_timeout(capture, 100), capture);
            Check(Native.pcap_set_immediate_mode(capture, 1), capture);
            int activated = Native.pcap_activate(capture);
            if (activated < 0 && skipDeviceEnumeration && !Devices().Contains(name, StringComparer.OrdinalIgnoreCase))
                throw new NotSupportedException("Npcap does not enumerate the current owned GO interface.");
            Check(activated, capture);
            var session = new NpcapSession(capture, activated);
            if (session.LinkType != 1) throw new NotSupportedException($"GO capture link type {session.LinkType} is not Ethernet. No monitor-mode change attempted.");
            if (Native.pcap_setnonblock(capture, 1, error) != 0) throw new IOException(Text(error));
            session.SetFilter(filter);
            return session;
        }
        catch { capture.Dispose(); throw; }
    }

    public void SetFilter(string filter)
    {
        ObjectDisposedException.ThrowIf(handle.IsClosed, this);
        if (string.Equals(currentFilter, filter, StringComparison.Ordinal)) return;
        Check(Native.pcap_compile(handle, out var program, filter, 1, uint.MaxValue), handle);
        try { Check(Native.pcap_setfilter(handle, ref program), handle); }
        finally { Native.pcap_freecode(ref program); }
        currentFilter = filter;
    }

    public void Send(byte[] frame) => SendSpan(frame);

    public unsafe void SendSpan(ReadOnlySpan<byte> frame)
    {
        ObjectDisposedException.ThrowIf(handle.IsClosed, this);
        if (frame.Length is < 14 or > 1514) throw new ArgumentException("Unexpected Ethernet frame length.");
        int result;
        fixed (byte* ptr = frame)
        {
            result = Native.pcap_sendpacket(handle, (IntPtr)ptr, frame.Length);
        }
        if (result < 0)
        {
            string error = Error(handle);
            // Packet.dll appends the numeric NDIS_STATUS_MEDIA_DISCONNECTED even with localized error text.
            if (error.TrimEnd().EndsWith("(2150891551)", StringComparison.Ordinal))
                throw new WifiDirectDisconnectedException(error);
            throw new IOException(error);
        }
    }

    public byte[]? Read()
    {
        ObjectDisposedException.ThrowIf(handle.IsClosed, this);
        int result = Native.pcap_next_ex(handle, out var header, out var packet);
        if (result == 0) return null;
        if (result < 0) throw new IOException(Error(handle));
        var h = Marshal.PtrToStructure<PacketHeader>(header);
        if (h.CapturedLength > 2048 || h.CapturedLength > h.OriginalLength || h.CapturedLength < 14)
            throw new IOException("Npcap returned an invalid or unsupported frame length.");
        var bytes = new byte[h.CapturedLength];
        Marshal.Copy(packet, bytes, 0, bytes.Length);
        return bytes;
    }

    public unsafe int ReadInto(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(handle.IsClosed, this);
        int result = Native.pcap_next_ex(handle, out var header, out var packet);
        if (result == 0) return 0;
        if (result < 0) throw new IOException(Error(handle));
        var h = *(PacketHeader*)header;
        if (h.CapturedLength > 2048 || h.CapturedLength > h.OriginalLength || h.CapturedLength < 14)
            throw new IOException("Npcap returned an invalid or unsupported frame length.");
        if ((int)h.CapturedLength > destination.Length) return 0;
        new ReadOnlySpan<byte>((void*)packet, (int)h.CapturedLength).CopyTo(destination);
        return (int)h.CapturedLength;
    }

    public void Dispose() => handle.Dispose();
    private static string Text(byte[] error) => System.Text.Encoding.UTF8.GetString(error).TrimEnd('\0');
    private static string Error(CaptureHandle h) => Marshal.PtrToStringAnsi(Native.pcap_geterr(h)) ?? "Npcap operation failed.";
    private static void Check(int result, CaptureHandle h) { if (result < 0) throw new IOException(Error(h)); }
    [StructLayout(LayoutKind.Sequential)] private struct Device { public IntPtr Next, Name, Description, Addresses; public uint Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct BpfProgram { public uint Length; public IntPtr Instructions; }
    // Windows C long is 32 bits, including on x64.
    [StructLayout(LayoutKind.Sequential)] public struct PacketHeader { public int Seconds, Microseconds; public uint CapturedLength, OriginalLength; }
    private sealed class CaptureHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public CaptureHandle(IntPtr pointer) : base(true) => SetHandle(pointer);
        protected override bool ReleaseHandle() { Native.pcap_close(handle); return true; }
    }

    private static class Native
    {
        static Native()
        {
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap", "wpcap.dll");
            if (!File.Exists(path)) throw new FileNotFoundException("Official Npcap is not installed. No driver was installed or loaded by this probe.", path);
            // Resolve Packet.dll from the same trusted installation directory, never the working directory.
            IntPtr library = LoadLibraryExW(path, IntPtr.Zero, 0x100 | 0x800);
            if (library == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to load the installed Npcap library.");
            NativeLibrary.SetDllImportResolver(typeof(NpcapSession).Assembly, (name, _, _) => name == "wpcap" ? library : IntPtr.Zero);
        }
        public static void Initialize() { }
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_findalldevs(out IntPtr devices, [Out] byte[] error);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern void pcap_freealldevs(IntPtr devices);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr pcap_create([MarshalAs(UnmanagedType.LPStr)] string device, [Out] byte[] error);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_set_snaplen(CaptureHandle handle, int length);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_set_promisc(CaptureHandle handle, int enabled);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_set_timeout(CaptureHandle handle, int timeout);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_set_immediate_mode(CaptureHandle handle, int enabled);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_activate(CaptureHandle handle);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_datalink(CaptureHandle handle);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr pcap_getevent(CaptureHandle handle);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_setnonblock(CaptureHandle handle, int enabled, [Out] byte[] error);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_compile(CaptureHandle handle, out BpfProgram program, [MarshalAs(UnmanagedType.LPStr)] string filter, int optimize, uint netmask);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_setfilter(CaptureHandle handle, ref BpfProgram program);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern void pcap_freecode(ref BpfProgram program);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_sendpacket(CaptureHandle handle, IntPtr frame, int length);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern int pcap_next_ex(CaptureHandle handle, out IntPtr header, out IntPtr packet);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr pcap_geterr(CaptureHandle handle);
        [DllImport("wpcap", CallingConvention = CallingConvention.Cdecl)] public static extern void pcap_close(IntPtr handle);
    }
}
