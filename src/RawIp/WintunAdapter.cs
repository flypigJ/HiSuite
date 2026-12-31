using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace HwCommShare.RawIp;

/// <summary>Owns a newly created temporary adapter and its session, never an existing adapter.</summary>
internal sealed class WintunAdapter : IDisposable
{
    private readonly IntPtr library;
    private readonly Close close;
    private readonly End end;
    private readonly Receive receive;
    private readonly Release release;
    private readonly Allocate allocate;
    private readonly Send send;
    private IntPtr adapter, session;
    internal IntPtr ReadEvent => Export<GetReadEvent>("WintunGetReadWaitEvent")(session);
    public Guid Id { get; private set; }=Guid.NewGuid();
    public IPAddress Address { get; private set; }=IPAddress.None;
    public uint InterfaceIndex { get; private set; }
    public string Name { get; private set; } = "";

    internal static string SanitizeAdapterName(string? rawName, bool internet = true)
    {
        if (!string.IsNullOrWhiteSpace(rawName))
        {
            var chars = new List<char>(rawName.Length);
            bool lastSpace = false;
            foreach (char ch in rawName)
            {
                char mapped = ch == '\u00B7' ? ' ' : ch;
                if (mapped < 0x20 || mapped is '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
                    continue;
                if (char.IsWhiteSpace(mapped))
                {
                    if (chars.Count > 0 && !lastSpace) { chars.Add(' '); lastSpace = true; }
                }
                else
                {
                    chars.Add(mapped);
                    lastSpace = false;
                }
                if (chars.Count >= 63) break;
            }
            string cleaned = new string(chars.ToArray()).Trim();
            if (cleaned.Length > 0) return cleaned;
        }
        return internet ? "华为手机" : "CommShare";
    }

    private WintunAdapter(string dll, string? adapterName = null, bool internet = false)
    {
        library=LoadLibraryExW(Path.GetFullPath(dll),IntPtr.Zero,0x100|0x800);
        if(library==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            close=Export<Close>("WintunCloseAdapter"); end=Export<End>("WintunEndSession");
            receive=Export<Receive>("WintunReceivePacket"); release=Export<Release>("WintunReleaseReceivePacket");
            allocate=Export<Allocate>("WintunAllocateSendPacket"); send=Export<Send>("WintunSendPacket");
            Guid id = Id;
            string cleanName = SanitizeAdapterName(adapterName, internet);
            var create = Export<Create>("WintunCreateAdapter");
            adapter = create(cleanName, "CommShare", ref id);
            if (adapter == IntPtr.Zero)
            {
                string fallback = $"{cleanName} {id.ToString("N")[..4]}";
                if (fallback.Length > 63) fallback = fallback[..63].TrimEnd();
                adapter = create(fallback, "CommShare", ref id);
                cleanName = fallback;
            }
            if(adapter==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(),"Wintun adapter creation failed.");
            Name = cleanName;
            Export<GetLuid>("WintunGetAdapterLUID")(adapter,out ulong luid);
            uint guidError=ConvertInterfaceLuidToGuid(ref luid,out Guid actualId);
            if(guidError!=0)throw new Win32Exception((int)guidError);Id=actualId;
            uint error=ConvertInterfaceLuidToIndex(ref luid,out uint index);
            if(error!=0) throw new Win32Exception((int)error); InterfaceIndex=index;
            session=Export<Start>("WintunStartSession")(adapter,0x200000);
            if(session==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(),"Wintun session creation failed.");
        }
        catch { if(adapter!=IntPtr.Zero) close?.Invoke(adapter); FreeLibrary(library); throw; }
    }

    public static WintunAdapter CreateTemporary(string dll, IPAddress destination) => CreateTemporary(dll, new[] { destination });

    public static WintunAdapter CreateTemporary(string dll, IReadOnlyList<IPAddress> destinations)
    {
        if (destinations.Count is < 1 or > 8 || destinations.Any(a => a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork))
            throw new ArgumentException("One to eight controlled IPv4 destinations are required.");
        var tun = Prepare(dll);
        try
        {
            foreach (var destination in destinations.Distinct())
                TunnelRoutes.Add(tun.InterfaceIndex, destination, 32, 1);
            return tun;
        }
        catch { tun.Dispose(); throw; }
    }

    // The new adapter has only a local /30 until the authenticated phone path passes its checks.
    internal static WintunAdapter Prepare(string dll, bool internet = false, string? adapterName = null)
    {
        var tun = new WintunAdapter(dll, adapterName, internet);
        try
        {
            string[] routes = TunnelRoutes.ReadPrefixes().ToArray();
            string[] candidates = ["10.203.31.2", "172.31.254.2", "192.168.254.2"];
            string? address = candidates.FirstOrDefault(candidate => !routes.Any(route => Overlaps(candidate, route)));
            if (address is null) throw new IOException("No collision-free temporary tunnel prefix is available.");
            tun.Address = IPAddress.Parse(address);
            if (!TryConfigureIpv4Fast(tun.InterfaceIndex, tun.Address, internet))
            {
                SetIpv4("address", $"name={tun.InterfaceIndex}", "source=static", $"address={tun.Address}/30", "gateway=none", "store=active");
                if (internet) SetIpv4("interface", $"interface={tun.InterfaceIndex}", "metric=1", "mtu=1400", "store=active");
                else SetIpv4("subinterface", $"interface={tun.InterfaceIndex}", "mtu=1400", "store=active");
            }
            return tun;
        }
        catch { tun.Dispose(); throw; }
    }

    private static bool Overlaps(string candidate,string route)
    {
        string[] p=route.Split('/');
        if(p.Length!=2||!int.TryParse(p[1],out int length)||length is <1 or >32||!IPAddress.TryParse(p[0],out var address))return false;
        byte[] a=IPAddress.Parse(candidate).GetAddressBytes(), b=address.GetAddressBytes();
        if(b.Length!=4) return false;
        uint x=System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(a), y=System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(b);
        int common=Math.Min(length,30); uint mask=uint.MaxValue<<(32-common); return (x&mask)==(y&mask);
    }

    internal uint? DefaultMetric { get; private set; }
    internal void SetDefault(uint? metric)
    {
        if (DefaultMetric == metric) return;
        if (metric is null) TunnelRoutes.Remove(InterfaceIndex, IPAddress.Any, 0);
        else if (DefaultMetric.HasValue) TunnelRoutes.ChangeMetric(InterfaceIndex, metric.Value);
        else TunnelRoutes.Add(InterfaceIndex, IPAddress.Any, 0, metric.Value);
        DefaultMetric = metric;
    }

    private IPAddress? dnsRoute;
    private bool dnsSet;
    internal void UsePhoneDns(IPAddress server, bool enabled)
    {
        if (server.GetAddressBytes() is not { Length: 4 } bytes || bytes[0] is 0 or 127 or >= 224)
            throw new ArgumentException("A phone-provided unicast IPv4 DNS server is required.");
        if (enabled && dnsRoute is null)
        {
            TunnelRoutes.Add(InterfaceIndex, server, 32, 1);
            dnsRoute = server;
        }
        if (dnsSet != enabled)
        {
            TunnelRoutes.SetDns(Id, enabled ? [server] : []);
            dnsSet = enabled;
        }
        if (!enabled && dnsRoute is not null)
        {
            TunnelRoutes.Remove(InterfaceIndex, dnsRoute, 32);
            dnsRoute = null;
        }
    }

    public bool IsReady() => FastInterfaceCheck.IsTunnelReady(Id, InterfaceIndex, Address);
    public bool StillPresent() => FastInterfaceCheck.Exists(Id);

    public byte[]? Read()
    {
        IntPtr bytes=receive(session,out uint size);
        if(bytes==IntPtr.Zero)
        {
            int error=Marshal.GetLastWin32Error(); if(error==259)return null;
            throw new Win32Exception(error,"Wintun receive failed.");
        }
        try
        {
            if(size is <20 or >65535) throw new IOException("Wintun returned an unsupported packet.");
            byte[] packet=new byte[size]; Marshal.Copy(bytes,packet,0,packet.Length);return packet;
        }
        finally { release(session,bytes); }
    }

    public unsafe int ReadInto(Span<byte> destination)
    {
        IntPtr bytes = receive(session, out uint size);
        if (bytes == IntPtr.Zero)
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 259) return 0;
            throw new Win32Exception(error, "Wintun receive failed.");
        }
        try
        {
            if (size is < 20 or > 65535) throw new IOException("Wintun returned an unsupported packet.");
            if ((int)size > destination.Length) return 0; // Oversized/unsupported MTU frame ignored safely.
            new ReadOnlySpan<byte>((void*)bytes, (int)size).CopyTo(destination);
            return (int)size;
        }
        finally { release(session, bytes); }
    }

    public void Write(byte[] packet) => WriteSpan(packet);

    public unsafe void WriteSpan(ReadOnlySpan<byte> packet)
    {
        IntPtr bytes = allocate(session, (uint)packet.Length);
        if (bytes == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Wintun transmit ring is unavailable.");
        packet.CopyTo(new Span<byte>((void*)bytes, packet.Length));
        send(session, bytes);
    }

    public void Dispose()
    {
        if(session!=IntPtr.Zero){end(session);session=IntPtr.Zero;}
        if(adapter!=IntPtr.Zero){close(adapter);adapter=IntPtr.Zero;FreeLibrary(library);}
    }

    private T Export<T>(string name) where T:Delegate=>Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library,name));
    private static void SetIpv4(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string value in new[] { "interface", "ipv4", "set" }.Concat(arguments))
            start.ArgumentList.Add(value);
        using var process = Process.Start(start) ?? throw new IOException("Could not configure the owned tunnel.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15000))
        {
            process.Kill();
            process.WaitForExit();
            throw new TimeoutException("Owned tunnel configuration timed out.");
        }
        if (process.ExitCode != 0)
            throw new IOException($"Owned tunnel IPv4 {arguments[0]} failed: {output.Result.Trim()} {error.Result.Trim()}");
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi,CharSet=CharSet.Unicode,SetLastError=true)] private delegate IntPtr Create(string name,string type,ref Guid id);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Close(IntPtr adapter);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void GetLuid(IntPtr adapter,out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi,SetLastError=true)] private delegate IntPtr Start(IntPtr adapter,uint capacity);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void End(IntPtr session);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate IntPtr GetReadEvent(IntPtr session);
    [UnmanagedFunctionPointer(CallingConvention.Winapi,SetLastError=true)] private delegate IntPtr Receive(IntPtr session,out uint length);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Release(IntPtr session,IntPtr packet);
    [UnmanagedFunctionPointer(CallingConvention.Winapi,SetLastError=true)] private delegate IntPtr Allocate(IntPtr session,uint length);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Send(IntPtr session,IntPtr packet);
    // Setting DadTransmits = 0 before CreateUnicastIpAddressEntry skips the 1-3s tentative DAD delay
    // on this point-to-point Layer-3 Wintun adapter and avoids two external netsh.exe spawns.
    private static bool TryConfigureIpv4Fast(uint interfaceIndex, IPAddress address, bool internet)
    {
        try
        {
            InitializeIpInterfaceEntry(out var ifRow);
            ifRow.Family = 2; // AF_INET
            ifRow.InterfaceIndex = interfaceIndex;
            if (GetIpInterfaceEntry(ref ifRow) != 0) return false;
            // MSDN SetIpInterfaceEntry requirement: SitePrefixLength must be 0 for IPv4.
            ifRow.SitePrefixLength = 0;
            ifRow.DadTransmits = 0;
            ifRow.NlMtu = 1400;
            if (internet)
            {
                ifRow.UseAutomaticMetric = 0;
                ifRow.Metric = 1;
            }
            if (SetIpInterfaceEntry(ref ifRow) != 0) return false;

            InitializeUnicastIpAddressEntry(out var addrRow);
            addrRow.AddressFamily = 2;
            addrRow.Ipv4Address = BitConverter.ToUInt32(address.GetAddressBytes());
            addrRow.InterfaceIndex = interfaceIndex;
            addrRow.PrefixOrigin = 1; // IpPrefixOriginManual
            addrRow.SuffixOrigin = 1; // IpSuffixOriginManual
            addrRow.OnLinkPrefixLength = 30;
            addrRow.SkipAsSource = 0;
            uint addrError = CreateUnicastIpAddressEntry(ref addrRow);
            return addrError is 0 or 5010; // NO_ERROR or ERROR_OBJECT_ALREADY_EXISTS
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException or Win32Exception)
        {
            return false;
        }
    }

    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)] private static extern IntPtr LoadLibraryExW(string file,IntPtr reserved,uint flags);
    [DllImport("kernel32")] [return:MarshalAs(UnmanagedType.Bool)] private static extern bool FreeLibrary(IntPtr library);
    [DllImport("iphlpapi")] private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid,out uint index);
    [DllImport("iphlpapi")] private static extern uint ConvertInterfaceLuidToGuid(ref ulong luid,out Guid id);
    [DllImport("iphlpapi")] private static extern void InitializeIpInterfaceEntry(out MibIpInterfaceRow row);
    [DllImport("iphlpapi")] private static extern uint GetIpInterfaceEntry(ref MibIpInterfaceRow row);
    [DllImport("iphlpapi")] private static extern uint SetIpInterfaceEntry(ref MibIpInterfaceRow row);
    [DllImport("iphlpapi")] private static extern void InitializeUnicastIpAddressEntry(out MibUnicastIpAddressRow row);
    [DllImport("iphlpapi")] private static extern uint CreateUnicastIpAddressEntry(ref MibUnicastIpAddressRow row);
}
