using CommShare.Desktop;
using HwCommShare.Independent;
using System.Runtime.InteropServices;
using Windows.Devices.Bluetooth;

namespace CommShare;

internal static partial class PopupChecks
{
    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern nint SendPopupMessage(nint hwnd, uint message, nint wParam, nint lParam);

    private sealed class TestSearch : IPhoneDiscovery
    {
        internal int Starts;
        internal NearbyDevice[] Found = [];
        internal bool Searching, Failed;
        public void SeedAccountCandidate(NearbyDevice? candidate) { }
        public void Start() { Starts++; Found = []; Searching = true; Failed = false; }
        public void Stop() => Searching = false;
        public (NearbyDevice[], bool, bool) Snapshot() => (Found, Searching, Failed);
        public void Dispose() { }
    }

    private static NearbyDevice CheckNamedPhone()
    {
        const string address = "00:00:00:00:00:02";
        const ushort phone = (ushort)BluetoothMajorClass.Phone;
        const string alias = "小杰的手机";
        var renamed = PhoneDiscovery.Candidate(alias, address, phone, null, null);
        if (renamed is not { Name: alias, Address: address, AccountCandidate: false } ||
            PhoneDiscovery.Candidate("My phone", address, phone, "", "") is null ||
            PhoneDiscovery.Candidate("Mate 80 Pro Max", address, phone, null, null) is null)
            throw new Exception("A phone with no manufacturer or model must remain discoverable after a rename.");
        if (PhoneDiscovery.Candidate(alias, address, null, null, "HUAWEI Mate 80 Pro Max") is null ||
            PhoneDiscovery.Candidate("Pura 80 Pro", address, 31, null, null) is null ||
            PhoneDiscovery.Candidate(alias, address, null, null, null) is not null ||
            PhoneDiscovery.Candidate("Mate 80", address, (ushort)BluetoothMajorClass.AudioVideo, "Huawei", null) is not null ||
            PhoneDiscovery.Candidate(alias, address, phone, "Other brand", null) is not null ||
            PhoneDiscovery.Candidate("HONOR 90", address, phone, null, null) is not null ||
            PhoneDiscovery.Candidate(alias, "00:00:00:00:00:00", phone, null, null) is not null)
            throw new Exception("Phone discovery accepted an unrelated device or lost the model fallback.");
        return renamed;
    }

    private static void CheckDiscovery(string path, bool capture)
    {
        var two = CheckNamedPhone();
        Directory.CreateDirectory(path);
        var search = new TestSearch();
        int wifiChecks = 0;
        var power = new TaskCompletionSource<WifiReadiness>();
        using var grant = new SharingGrant();
        grant.PrepareAsync().GetAwaiter().GetResult();
        using var popup = new SharingWindow(grant, token =>
        {
            wifiChecks++;
            return power.Task.WaitAsync(token);
        }, search);
        File.WriteAllText(ProductStorage.TargetNameFile, "我的 Pura 80 Pro");
        popup.ApplyTheme(PopupTheme.Dark);
        var work = Screen.PrimaryScreen!.WorkingArea;
        int center = work.Left + work.Width / 4;
        var trayIcon = new Rectangle(center - 16, work.Bottom + 2, 32, 32);
        popup.FitTo(work, trayIcon);
        popup.ShowAnimated();
        Pump(310);
        var bounds = popup.Bounds;
        int gap = popup.LogicalToDeviceUnits(8);
        if (bounds.Left + bounds.Width / 2 != center || bounds.Bottom != work.Bottom - gap)
            throw new Exception("Popup was not centered over the tray icon.");
        var viewport = popup.Controls.OfType<Panel>().Single();
        var picker = Descendants(popup).OfType<DevicePicker>().Single();
        void Save(string name)
        {
            if (!capture) return;
            string file = Path.Combine(path, name + ".png");
            CaptureWindow(popup, file);
            if (name is "single" or "devices" or "dropdown")
            {
                // A centered button can still paint its handset on the left.
                // Exclude the optional chevron and check each visible band.
                using var image = new Bitmap(file);
                var row = popup.RectangleToClient(picker.ToggleBounds);
                row.Inflate(-popup.LogicalToDeviceUnits(26), 0);
                int split = row.Top + popup.LogicalToDeviceUnits(34);
                CheckInk(row.Top, split);
                CheckInk(split, row.Bottom);
                void CheckInk(int top, int bottom)
                {
                    int left = row.Right, right = row.Left;
                    for (int y = top; y < bottom; y++)
                    for (int x = row.Left; x < row.Right; x++)
                    {
                        if (image.GetPixel(x, y).GetBrightness() < .5f) continue;
                        left = Math.Min(left, x);
                        right = Math.Max(right, x);
                    }
                    if (left >= right || Math.Abs(left + right + 1 - image.Width) > popup.LogicalToDeviceUnits(3))
                        throw new Exception($"Off-center phone artwork in {name}, rows {top}–{bottom}: {left}–{right}.");
                }
            }
        }
        var trace = new List<string> { "stage,elapsed,height,bottom" };
        void Animate(string stage, string button)
        {
            var heights = new HashSet<int> { popup.Height };
            var clock = System.Diagnostics.Stopwatch.StartNew();
            void Record(object? _, EventArgs args)
            {
                heights.Add(popup.Height);
                trace.Add($"{stage},{clock.ElapsedMilliseconds},{popup.Height},{popup.Bottom}");
            }
            popup.SizeChanged += Record;
            var action = FindButton(popup, button);
            if (!action.CanSelect || !action.Enabled || !popup.Visible)
                throw new Exception($"Action unavailable at {stage}: {action.Bounds}, {popup.Bounds}, {action.Enabled}.");
            action.PerformClick();
            // The resize clock starts after WinForms measures and snapshots the target.
            long layoutMs = clock.ElapsedMilliseconds;
            bool sampled = false;
            do
            {
                Application.DoEvents();
                if (popup.Width != bounds.Width || popup.Bottom != bounds.Bottom || popup.Left != bounds.Left ||
                    viewport.HorizontalScroll.Visible || viewport.VerticalScroll.Visible)
                    throw new Exception($"Placement or scroll changed during {stage}.");
                if (!sampled && clock.ElapsedMilliseconds - layoutMs >= 100 && capture)
                {
                    sampled = true;
                    DwmFlush();
                    Save(stage + "-mid");
                }
                Thread.Sleep(4);
            } while (clock.ElapsedMilliseconds - layoutMs < 320);
            popup.SizeChanged -= Record;
            Present();
            Save(stage);
            Console.WriteLine($"{stage}: {heights.Count} heights, {heights.First()} -> {popup.Height}, layout {layoutMs}ms");
            if (popup.Height != viewport.Controls[0].Height)
                throw new Exception($"Animation did not settle to the measured window height during {stage}.");
            if (stage == "searching" && heights.Count != 1)
                throw new Exception("The handset and search views should have the same height.");
            if (UiMotion.Enabled && stage != "searching" && heights.Count < 4)
                throw new Exception($"Abrupt height change in {stage}. {clock.ElapsedMilliseconds} ms, {string.Join(" / ", trace.TakeLast(4))}");
        }
        Save("paired");
        Animate("confirm", "更换手机");
        Animate("cancel", "保留配对");
        if (popup.Bounds != bounds) throw new Exception("Cancel did not return to the original placement.");
        FindButton(popup, "更换手机").PerformClick();
        Pump(65);
        FindButton(popup, "保留配对").PerformClick();
        Pump(290);
        if (popup.Bounds != bounds || popup.Controls.OfType<PopupResizeSurface>().Single().Visible)
            throw new Exception("Reversing an unfinished height transition left an overlay or incorrect bounds.");
        FindButton(popup, "更换手机").PerformClick();
        Pump(300);
        Animate("searching", "清除配对");
        if (wifiChecks != 1 || search.Starts != 0) throw new Exception("Discovery did not wait for the radio.");
        power.SetResult(WifiReadiness.Enabled);
        Pump(100);
        if (search.Starts != 1) throw new Exception("Discovery did not start after enabling Wi-Fi.");
        var pair = FindButton(popup, "开始配对");
        var retry = FindButton(popup, "重新搜索");
        var stable = (popup.Bounds, picker.Bounds, pair.Bounds, retry.Bounds);
        void Check(bool enabled, string stage)
        {
            Pump(570);
            if (!picker.Visible || !pair.Visible || pair.Enabled != enabled ||
                (popup.Bounds, picker.Bounds, pair.Bounds, retry.Bounds) != stable ||
                viewport.VerticalScroll.Visible || viewport.HorizontalScroll.Visible)
                throw new Exception($"Picker/buttons jumped or incorrect enabled state during {stage}.");
            Save(stage);
        }
        Check(false, "empty");
        var one = new NearbyDevice("华为 Pura 80 Pro", "00:00:00:00:00:01") { AccountCandidate = true };
        search.Found = [one];
        Check(true, "single");
        picker.Controls.OfType<Button>().Single().PerformClick();
        Pump(260);
        if (picker.DroppedDown || picker.SelectedItem != one || popup.Bounds != stable.Item1)
            throw new Exception("A single phone must not open a duplicate picker.");
        search.Found = [one, two];
        Check(true, "devices");
        if (picker.SelectedItem != one) throw new Exception("Missing account default.");
        var toggle = picker.Controls.OfType<Button>().Single();
        Rectangle Position(Control c) => c.RectangleToScreen(c.ClientRectangle);
        var fixedRow = Position(toggle);
        var fixedButtons = (Position(pair), Position(retry));
        if (Math.Abs(fixedRow.Left + fixedRow.Right - 2 * center) > 1 ||
            Math.Abs(Position(pair).Left + Position(retry).Right - 2 * center) > 1 ||
            Math.Abs(pair.Width - retry.Width) > 1 || Position(pair).Top != Position(retry).Top)
            throw new Exception("Phone and paired actions must share the popup centerline.");
        void ToggleAndCheck(bool expanded)
        {
            toggle.PerformClick();
            Pump(285);
            if (picker.DroppedDown != expanded || Position(toggle) != fixedRow ||
                fixedButtons != (Position(pair), Position(retry)) || picker.Controls.Count != (expanded ? 2 : 1) ||
                viewport.HorizontalScroll.Visible || viewport.VerticalScroll.Visible)
                throw new Exception($"Picker is not anchored or failed to toggle: {expanded}, {Position(toggle)}, {fixedRow}.");
        }
        ToggleAndCheck(true);
        Save("dropdown");
        ToggleAndCheck(false);
        // Exercise hit testing through the resize snapshot, not just Button.PerformClick.
        // Dispatch only to our own form, without moving the hardware cursor.
        void ClickAtRow()
        {
            var point = new Point(fixedRow.Right - popup.LogicalToDeviceUnits(16), fixedRow.Top + fixedRow.Height / 2);
            var target = Control.FromHandle(WindowFromPoint(point));
            if (target?.FindForm() != popup) throw new Exception("The test row is obscured.");
            var offset = target.PointToClient(point);
            nint coords = (offset.Y << 16) | offset.X;
            SendPopupMessage(target.Handle, 0x201, 1, coords);
            SendPopupMessage(target.Handle, 0x202, 0, coords);
        }
        if (capture)
        {
            ClickAtRow();
            if (!picker.DroppedDown) throw new Exception("The first pointer click did not expand the row.");
            Pump(65);
            ClickAtRow();
            Pump(300);
            if (picker.DroppedDown || Position(toggle) != fixedRow || popup.Bounds != stable.Item1)
                throw new Exception("A second click during the animation failed to restore the original phone.");
        }
        toggle.PerformClick();
        Pump(260);
        var escape = Message.Create(toggle.Handle, 0x100, (nint)Keys.Escape, 0);
        toggle.PreProcessMessage(ref escape);
        Pump(280);
        if (!popup.Visible || picker.DroppedDown || popup.Bounds != stable.Item1)
            throw new Exception("Escape should collapse the phone list before hiding the panel.");
        ToggleAndCheck(true);
        picker.Controls.OfType<Button>().Single(c => c.Text == two.Name).PerformClick();
        Pump(280);
        search.Found = [one with { Name = "华为 Pura 80" }, two];
        Check(true, "selected");
        if (picker.DroppedDown || picker.SelectedItem != two)
            throw new Exception("Discovery replaced the explicit selection.");
        search.Found = [one, two, .. Enumerable.Range(3, 4).Select(i =>
            new NearbyDevice($"华为 Mate {i}0", $"00:00:00:00:00:0{i}"))];
        Pump(570);
        toggle.PerformClick();
        Pump(280);
        FindButton(picker, "更多手机").PerformClick();
        Pump(280);
        var last = search.Found[^1];
        FindButton(picker, last.Name).PerformClick();
        Pump(280);
        if (picker.DroppedDown || picker.SelectedItem != last || popup.Bounds != stable.Item1)
            throw new Exception("A phone on the second page was not reachable.");
        retry.PerformClick();
        Check(false, "rescan");
        search.Searching = false;
        search.Failed = true;
        Check(false, "disabled");
        popup.ApplyTheme(PopupTheme.Light);
        search.Found = [one];
        Check(true, "light");
        if (wifiChecks != 2 || search.Starts != 2) throw new Exception("Rescan bypassed radio checks.");
        popup.FitTo(work, new Rectangle(work.Left, work.Bottom, 16, 16));
        if (popup.Left != work.Left + gap) throw new Exception("Popup overflowed the left edge.");
        popup.FitTo(work, new Rectangle(work.Right - 16, work.Bottom, 16, 16));
        if (popup.Right != work.Right - gap) throw new Exception("Popup overflowed the right edge.");
        popup.FitTo(work, new Rectangle(center - 16, work.Top - 32, 32, 32));
        if (popup.Top != work.Top + gap || popup.Left + popup.Width / 2 != center)
            throw new Exception("Top taskbar placement failed.");
        var overflow = new Rectangle(center - 16, work.Bottom - 80, 32, 32);
        popup.FitTo(work, overflow);
        if (popup.Bottom != overflow.Top - gap || popup.Left + popup.Width / 2 != center)
            throw new Exception("Overflow icon anchor was ignored.");
        File.WriteAllLines(Path.Combine(path, "changes.csv"), trace);
        Console.WriteLine($"Passed: anchored resize and stable discovery at {popup.DeviceDpi} DPI, animation={UiMotion.Enabled}.");
        popup.Hide();
    }
}
