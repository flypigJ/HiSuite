using System.Text;
using CommShare.Desktop;

namespace CommShare;

internal static partial class PopupChecks
{
    private static void CheckTile(SharingWindow popup, string samples)
    {
        Directory.CreateDirectory(samples);
        var frame = new TileFrame();
        void Require(bool check, string message)
        {
            if (!check) throw new InvalidOperationException(message);
        }
        void Click(TileCommand requested)
        {
            var resolved = popup.Tile.Resolve(requested);
            popup.ApplyTileCommandAsync(resolved).GetAwaiter().GetResult();
            popup.ApplyTheme(PopupTheme.Dark);
        }

        Require(!popup.Visible && !popup.IsSessionActive && popup.Tile.Phase == TilePhase.Pair &&
            popup.Tile.Resolve(TileCommand.Enable) == TileCommand.Open,
            "The startup tile must open pairing before the first popup or connection");
        File.WriteAllBytes(Path.Combine(samples, "pair.bin"), frame.Render(popup.Tile).ToArray());
        SeedPairing();
        var atlas = TileFrame.IconSheet();
        Require(atlas.Length == 10496 && atlas.Take(4096).Any(v => v > 100) &&
            atlas.Skip(4096).Chunk(1600).All(c => c.Any(v => v > 160)), "Missing app icon layer");
        File.WriteAllBytes(Path.Combine(samples, "icons.bin"), atlas);
        popup.ApplyTheme(PopupTheme.Dark);
        Require(popup.Tile.Phase == TilePhase.Off, "Unexpected idle state");
        Click(TileCommand.Enable);
        Require(popup.Tile.Phase == TilePhase.Mobile && popup.Tile.Route == "phone", "Left switch didn't request phone");
        var mobile = popup.Tile with
        {
            Phone = "Pura 80 Pro",
            Signal = new(4, null, "phone", false, Traffic.Upload),
            Usage = new(12750684, 453551882)
        };
        byte[] upload = frame.Render(mobile).ToArray();
        File.WriteAllBytes(Path.Combine(samples, "mobile.bin"), upload);
        Require(upload.Length == 2176 && upload[0] == 2 && upload[1] == 3 && upload[3] == 2 &&
            upload[4] == 4 && upload[5] == 1 && upload[6] == 5 && upload[7] == 1 &&
            upload.Skip(TileFrame.Mask).Any(p => p > 128), "Signal, activity, fallback label, or mask missing");
        string Slot(int offset) => Encoding.Unicode.GetString(upload, offset, 40).TrimEnd('\0');
        Require(Slot(264) == mobile.Usage!.Value.Total && Slot(304) == LinkUsage.Format(12750684) &&
            Slot(344) == LinkUsage.Format(453551882), "Incorrect session counters");
        var down = mobile with { Signal = mobile.Signal with { Activity = Traffic.Download } };
        var download = frame.Render(down).ToArray();
        var zero = frame.Render(down with { Signal = down.Signal with { Bars = 0 } }).ToArray();
        var unknown = frame.Render(down with { Signal = down.Signal with { Bars = null } }).ToArray();
        Require(zero[4] == 0 && unknown[4] == byte.MaxValue &&
            !zero.AsSpan(TileFrame.Mask).SequenceEqual(unknown.AsSpan(TileFrame.Mask)),
            "A missing signal reading must not look like a reported zero.");
        Require(download[5] == 2 && !download.AsSpan(TileFrame.Mask).SequenceEqual(upload.AsSpan(TileFrame.Mask)),
            "Direction masks did not change");
        File.WriteAllBytes(Path.Combine(samples, "download.bin"), download);
        var four = down with { Signal = down.Signal with { Radio = "4G" }, Phone = new string('长',62) + "📱extra" };
        var radio = frame.Render(four).ToArray();
        Require(radio[6] == 4 && radio[132] == 0 && radio[133] == 0 && radio[134] == 0 &&
            !download.AsSpan(TileFrame.Mask).SequenceEqual(radio.AsSpan(TileFrame.Mask)), "Reported 4G or name truncation");
        Click(TileCommand.Disable);
        Require(popup.Tile.Phase == TilePhase.Standby && popup.Tile.Route == "wifi", "Wi-Fi standby");
        File.WriteAllBytes(Path.Combine(samples, "wifi.bin"), frame.Render(popup.Tile with {Phone = mobile.Phone}).ToArray());
        var standby = frame.Render(popup.Tile with { Signal = new(4, null, "wifi", false) }).ToArray();
        var occupied = Enumerable.Range(0, TileFrame.Width * TileFrame.Height)
            .Where(i => standby[TileFrame.Mask + i] > 35).Select(i => i % TileFrame.Width).ToArray();
        Require(occupied.Length != 0 && Math.Abs(occupied.Min() + occupied.Max() - (TileFrame.Width-1)) <= 3,
            "Standby bars are not centered");
        Click(TileCommand.Enable);
        Require(popup.Tile.Phase == TilePhase.Mobile && popup.Tile.Route == "phone", "Resume from standby");
        Click(TileCommand.Auto);
        Require(popup.Tile.Route == "auto", "Auto command");
        SharingGrant.WriteStatus("auto", "wifi-limited");
        popup.ApplyTheme(PopupTheme.Dark);
        Require(popup.Tile.Resolve(TileCommand.Wifi) == TileCommand.Poll &&
            popup.Tile.Resolve(TileCommand.Disable) == TileCommand.Stop, "Unusable Wi-Fi selected");
        Click(TileCommand.Disable);
        SharingGrant.Finish();
        popup.ApplyTheme(PopupTheme.Dark);
        Require(popup.Tile.Phase == TilePhase.Off && popup.Tile.Usage is null &&
            popup.Tile.Resolve(TileCommand.Stop) == TileCommand.Poll, "Stale usage or double stop");
        File.WriteAllBytes(Path.Combine(samples, "off.bin"), frame.Render(popup.Tile with {Phone = mobile.Phone}).ToArray());
        Require((popup.Tile with { Phase = TilePhase.Connecting }).Resolve(TileCommand.Disable) == TileCommand.Stop,
            "Cancel while connecting");
        Console.WriteLine("OK: unpaired startup, tile session, routing, limited Wi-Fi, masks, 5A/4G, usage, UTF-16 and stale commands");
    }
}
