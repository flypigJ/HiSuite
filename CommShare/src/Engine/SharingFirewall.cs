using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using HwCommShare.RawIp;

internal sealed class SharingFirewall : IDisposable
{
    private readonly INetFwRules rules;
    private readonly string name;
    internal int AuthPort { get; }
    internal int BusinessPort { get; }

    private SharingFirewall(INetFwRules rules, string name, int auth, int business)
    {
        this.rules = rules;
        this.name = name;
        AuthPort = auth;
        BusinessPort = business;
    }

    internal static SharingFirewall Open(IPAddress address, Guid adapter)
    {
        string alias = FastInterfaceCheck.TryGetInterfaceAlias(adapter) ??
            NetworkInterface.GetAllNetworkInterfaces().Single(n => Guid.TryParse(n.Id, out var id) && id == adapter).Name;
        // Reserve both OS-assigned ports together while installing the rule, before the first listen.
        using var auth = Reserve(address);
        using var business = Reserve(address);
        int first = ((IPEndPoint)auth.LocalEndPoint!).Port;
        int second = ((IPEndPoint)business.LocalEndPoint!).Port;
        var policy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!)!;
        var rule = (INetFwRule)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true)!)!;
        INetFwRules? rules = null;
        var name = "CommShare.Direct." + adapter.ToString("N");
        try
        {
            rules = policy.Rules;
            rule.Name = name;
            rule.ApplicationName = Environment.ProcessPath!;
            rule.Protocol = 6;
            rule.LocalPorts = $"{first},{second}";
            rule.LocalAddresses = address.ToString();
            rule.RemoteAddresses = "LocalSubnet";
            rule.Interfaces = new object[] { alias };
            rule.Direction = 1;
            rule.Action = 1;
            rule.Enabled = true;
            rules.Add(rule);
            return new SharingFirewall(rules, name, first, second);
        }
        catch { if (rules is not null) Marshal.ReleaseComObject(rules); throw; }
        finally
        {
            Marshal.ReleaseComObject(rule);
            Marshal.ReleaseComObject(policy);
        }
    }

    // Read-only COM vtable self-test that verifies HNetCfg.FwPolicy2, HNetCfg.FWRule
    // (in-memory only, never persisted) and INetworkListManager under ILLink trimming.
    internal static int SelfTest()
    {
        var policy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!)!;
        INetFwRules? rules = null;
        try
        {
            rules = policy.Rules;
            if (rules.Count < 0) throw new InvalidOperationException("Invalid firewall rules count.");
        }
        finally
        {
            if (rules is not null) Marshal.ReleaseComObject(rules);
            Marshal.ReleaseComObject(policy);
        }

        var rule = (INetFwRule)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true)!)!;
        try
        {
            rule.Name = "CommShare.SelfTest";
            rule.ApplicationName = Environment.ProcessPath!;
            rule.Protocol = 6;
            rule.LocalPorts = "5000,5001";
            rule.LocalAddresses = "192.168.49.1";
            rule.RemoteAddresses = "LocalSubnet";
            var sampleNic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback && Guid.TryParse(n.Id, out _));
            if (sampleNic is not null)
            {
                string? fastAlias = FastInterfaceCheck.TryGetInterfaceAlias(Guid.Parse(sampleNic.Id));
                if (fastAlias != sampleNic.Name) throw new InvalidOperationException("FastInterfaceCheck alias mismatch.");
                rule.Interfaces = new object[] { fastAlias };
            }
            rule.Direction = 1;
            rule.Action = 1;
            rule.Enabled = true;
            if (rule.Name != "CommShare.SelfTest" || rule.Protocol != 6 || rule.Direction != 1 || rule.Action != 1 || !rule.Enabled)
                throw new InvalidOperationException("Firewall COM vtable round-trip mismatch.");
        }
        finally
        {
            Marshal.ReleaseComObject(rule);
        }

        _ = InternetSelection.Inspect(Guid.Empty, 0);
        return 3;
    }

    private static Socket Reserve(IPAddress address)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        try { socket.Bind(new IPEndPoint(address, 0)); return socket; }
        catch { socket.Dispose(); throw; }
    }

    public void Dispose()
    {
        try { rules.Remove(name); }
        finally { Marshal.ReleaseComObject(rules); }
    }

    [ComImport, Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetFwRules
    {
        int Count { get; }
        void Add([MarshalAs(UnmanagedType.Interface)] INetFwRule rule);
        void Remove([MarshalAs(UnmanagedType.BStr)] string name);
        [return: MarshalAs(UnmanagedType.Interface)] INetFwRule Item([MarshalAs(UnmanagedType.BStr)] string name);
        object NewEnum { [return: MarshalAs(UnmanagedType.IUnknown)] get; }
    }

    [ComImport, Guid("98325047-C671-4174-8D81-DEFCD3F03186"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetFwPolicy2
    {
        int CurrentProfileTypes { get; }
        [return: MarshalAs(UnmanagedType.VariantBool)] bool get_FirewallEnabled(int profileType);
        void put_FirewallEnabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool enabled);
        [return: MarshalAs(UnmanagedType.Struct)] object get_ExcludedInterfaces(int profileType);
        void put_ExcludedInterfaces(int profileType, [MarshalAs(UnmanagedType.Struct)] object interfaces);
        [return: MarshalAs(UnmanagedType.VariantBool)] bool get_BlockAllInboundTraffic(int profileType);
        void put_BlockAllInboundTraffic(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool block);
        [return: MarshalAs(UnmanagedType.VariantBool)] bool get_NotificationsDisabled(int profileType);
        void put_NotificationsDisabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);
        [return: MarshalAs(UnmanagedType.VariantBool)] bool get_UnicastResponsesToMulticastBroadcastDisabled(int profileType);
        void put_UnicastResponsesToMulticastBroadcastDisabled(int profileType, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);
        INetFwRules Rules { [return: MarshalAs(UnmanagedType.Interface)] get; }
    }

    [ComImport, Guid("AF230D27-BABA-4E42-ACED-F524F22CFCE2"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetFwRule
    {
        string Name { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string Description { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string ApplicationName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string ServiceName { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        int Protocol { get; set; }
        string LocalPorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string RemotePorts { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string LocalAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string RemoteAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        string IcmpTypesAndCodes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        int Direction { get; set; }
        object Interfaces { [return: MarshalAs(UnmanagedType.Struct)] get; [param: MarshalAs(UnmanagedType.Struct)] set; }
        string InterfaceTypes { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
        string Grouping { [return: MarshalAs(UnmanagedType.BStr)] get; [param: MarshalAs(UnmanagedType.BStr)] set; }
        int Profiles { get; set; }
        bool EdgeTraversal { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
        int Action { get; set; }
    }
}
