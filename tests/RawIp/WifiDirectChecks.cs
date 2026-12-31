internal static class WifiDirectChecks
{
    // Run on a Windows host with a stable network. Call Native directly so a
    // failed API or layout check cannot pass by silently using Managed twice.
    internal static void CompareLiveInterfaces()
    {
        var original = Ipv4Adapter.Managed();
        var active = Ipv4Adapter.Native();
        if (original.Length == 0 || original.Length != active.Length)
            throw new Exception("IPv4 adapter counts differ or no interfaces were found.");
        foreach (var nic in original)
        {
            var live = active.Single(a => a.Id == nic.Id);
            if (live.Index != nic.Index || live.Type != nic.Type || live.Name != nic.Name ||
                live.Description != nic.Description || !live.Mac.SequenceEqual(nic.Mac) ||
                !live.Addresses.ToHashSet().SetEquals(nic.Addresses))
                throw new Exception("IPv4 adapter identity or address mismatch.");
            foreach (var address in nic.Addresses)
            {
                var owner = Ipv4Adapter.AssignedOwner(nic.Id, address);
                var expected = WifiDirectInterface.FindAssigned(nic.Id, address);
                if ((expected != null) != owner.HasValue ||
                    owner.HasValue && (owner.Value.Index != live.Index || owner.Value.Description != live.Description))
                    throw new Exception("Wi-Fi Direct source validation mismatch.");
            }
        }
        Console.WriteLine($"Matched {active.Length} live IPv4 adapters and their Wi-Fi Direct assignments.");
    }

    internal static void Run(Action<bool, string> require)
    {
        static WifiDirectInterface Port(string name, uint? mode, bool ipv4 = true) =>
            new(Guid.NewGuid(), WifiDirectInterface.Identify(name, mode), ipv4);

        const string legacy = "Microsoft Wi-Fi Direct Virtual Adapter";
        var station = Port("Intel(R) Wi-Fi 7 BE200 320MHz", 0x04);
        var vendor = Port("Intel(R) Wi-Fi 7 BE200 320MHz #5", 0x20);
        var microsoft = Port(legacy + " #4", 0x20);
        var client = Port(legacy + " #2", 0x40);
        var before = new HashSet<Guid> { station.Id };
        require(!station.InUse && !station.CanHost, "A physical WLAN station is not a Direct group");
        require(client.InUse && !client.CanHost, "A Wi-Fi Direct client blocks a new group but cannot host it");
        require(WifiDirectInterface.FindOwner([station, vendor], before, null) == vendor.Id,
            "An Intel-named BE200 group owner can start alongside its station");
        require(!Port("Intel(R) Wi-Fi 7 BE200 320MHz #5", null).CanHost,
            "A numbered vendor adapter alone cannot prove group ownership");
        require(Port(legacy, null).CanHost && Port(legacy + " #12", null).CanHost,
            "Legacy drivers without mode queries, including numbered interfaces");
        require(!Port(legacy, 0x04).InUse && !Port(legacy + " #2", 0x10).CanHost,
            "An explicit non-group mode wins over a legacy name");
        require(!Port("Wireless", 0x20, ipv4: false).CanHost, "A group without IPv4 cannot carry this link");

        // Windows exposes these as separate Up interfaces alongside the AX211 group.
        var filters = new[] { "WFP Native MAC Layer LightWeight Filter", "Native WiFi Filter Driver",
            "Npcap Packet Driver (NPCAP)", "QoS Packet Scheduler", "WFP 802.3 MAC Layer LightWeight Filter" }
            .Select(label => Port(legacy + " #4-" + label + "-0000", null, ipv4: false)).ToArray();
        require(filters.All(port => !port.InUse), "A filter cannot claim a busy group before startup");
        require(WifiDirectInterface.FindOwner([station, .. filters, microsoft], before, null) == microsoft.Id,
            "The AX211 group is unique even when five filter adapters come up with it");
        require(!Port(legacy + " #4-Npcap Packet Driver (NPCAP)-0000", null).CanHost,
            "A filter description is excluded independently of IPv4 support");
        require(WifiDirectInterface.FindOwner([station with { Role = WifiDirectRole.Owner }], before, null) is null,
            "A pre-existing interface cannot be adopted by a new publisher");
        require(WifiDirectInterface.FindOwner([vendor, microsoft], before, null) is null,
            "Ambiguous new group owners must not be guessed");
        require(WifiDirectInterface.FindOwner([vendor, microsoft], before, vendor.Id) == vendor.Id &&
            WifiDirectInterface.FindOwner([microsoft], before, vendor.Id) is null,
            "Once selected the interface cannot drift to another group");
    }
}
