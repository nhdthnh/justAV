using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>Cửa sổ quản lý. Đóng cửa sổ không tắt bảo vệ.</summary>
    public class MainForm : Form
    {
        const long EnoughHashes = 10000;
        public const int FirewallPage = 3;
        readonly Core core;
        ScanJob job;
        int threats;

        readonly List<Button> nav = new List<Button>();
        readonly List<Panel> pages = new List<Panel>();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 400 };
        Label statusTitle, statusText, dbState, stats, scanStatus, appState;
        Panel banner;
        CheckBox realtime, holdSus, autostart, autoUpdate;
        ListView found, qlist, log, fwRules, fwChanges;
        Label fwState, fwTitle, fwText;
        Panel fwBanner;
        Button fwPower, fwToggle, fwDelete;
        bool fwBusy;
        ComboBox fwFilter;
        TextBox fwSearch;
        CheckBox fwAlerts;
        int fwShown = -1, fwChangesShown = -1;
        Button btnQuick, btnFolder, btnFull, btnStop, btnQuar;
        ProgressBar progress;

        /// <summary>Agent đang thoát: đóng thật, kể cả khi đang quét.</summary>
        public bool Exiting;
        public bool Scanning { get { return job != null; } }
        /// <summary>Người dùng đóng cửa sổ khi đang quét: cửa sổ được ẩn và việc quét chạy tiếp.</summary>
        public event Action HiddenForScan;
        /// <summary>Quét xong: (tóm tắt, số mục đang có trong danh sách phát hiện).</summary>
        public event Action<string, int> ScanDone;

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (job != null && !Exiting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                var h = HiddenForScan; if (h != null) h();
                return;
            }
            base.OnFormClosing(e);
        }

        public MainForm(Core core)
        {
            this.core = core;
            Build();
            LoadLog();
            RefreshQuarantine();
            realtime.Checked = core.Monitor != null;
            holdSus.Checked = core.Flag("quarantineSuspicious");
            autoUpdate.Checked = core.AppUpdate.AutoInstall;
            autoUpdate.CheckedChanged += (s, e) => core.Set("autoUpdate", autoUpdate.Checked ? "1" : "0");
            fwAlerts.Checked = core.Flag("firewallAlerts");
            fwAlerts.CheckedChanged += (s, e) => core.Set("firewallAlerts", fwAlerts.Checked ? "1" : "0");
            using (var k = Registry.CurrentUser.OpenSubKey(Setup.RunKey)) autostart.Checked = k != null && k.GetValue(Setup.RunName) != null;
            realtime.AutoCheck = false; // tắt phải qua hộp thoại xác nhận
            realtime.Click += (s, e) => { Guard.PauseOrResume(core, this); UpdateState(); };
            holdSus.CheckedChanged += (s, e) =>
            { core.Set("quarantineSuspicious", holdSus.Checked ? "1" : "0"); if (core.Monitor != null) core.Monitor.QuarantineSuspicious = holdSus.Checked; };
            autostart.CheckedChanged += (s, e) => Setup.Autostart(autostart.Checked, Application.ExecutablePath);
            IntPtr force = Handle;
            core.Logged += OnLogged;
            core.Detected += OnDetected;
            timer.Tick += (s, e) => UpdateState();
            UpdateState();
            timer.Start();
        }

        // ---------- Giao diện ----------
        void Build()
        {
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = "justAV";
            Font = new Font("Segoe UI", 10f);
            BackColor = Theme.Bg; ForeColor = Theme.Ink;
            ClientSize = new Size(1060, 760);
            MinimumSize = new Size(940, 700);
            StartPosition = FormStartPosition.CenterScreen;

            var main = new Panel { Dock = DockStyle.Fill, Padding = new Padding(28, 22, 28, 22) };
            var side = new Panel { Dock = DockStyle.Left, Width = 200, BackColor = Theme.Side };
            Controls.Add(main); Controls.Add(side);
            string[] names = { "Tổng quan", "Quét", "Cách ly", "Tường lửa", "Nhật ký" };
            for (int i = names.Length - 1; i >= 0; i--)
            {
                int n = i;
                var b = Theme.NavBtn(names[i]);
                b.Click += (s, e) => ShowPage(n);
                side.Controls.Add(b); nav.Insert(0, b);
            }
            side.Controls.Add(new Label { Text = "justAV", Dock = DockStyle.Top, Height = 72, ForeColor = Color.White,
                Font = new Font("Segoe UI Semibold", 16f), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(16, 0, 0, 0) });
            // Góc dưới thanh bên: nút đổi giao diện sáng/tối và tên tác giả.
            themeBtn = Theme.NavBtn("");
            themeBtn.Dock = DockStyle.Bottom; themeBtn.Height = 42; themeBtn.Font = new Font("Segoe UI", 9.5f);
            themeBtn.Click += (s, e) => { Theme.Set(!Theme.Dark); core.Set("theme", Theme.Dark ? "1" : "0"); };
            Theme.Changed += OnThemeChanged;
            UpdateThemeButton();
            var author = new Label { Text = "Phiên bản " + Program.Version + "\nTác giả: " + Theme.Author, Dock = DockStyle.Bottom, Height = 52,
                ForeColor = Color.FromArgb(170, 182, 198), Font = new Font("Segoe UI", 8.5f), Padding = new Padding(18, 0, 0, 10), TextAlign = ContentAlignment.BottomLeft };
            side.Controls.Add(themeBtn); side.Controls.Add(author);
            foreach (var p in new[] { Overview(), ScanPage(), QuarantinePage(), FirewallPanel(), LogPage() })
            { p.Dock = DockStyle.Fill; main.Controls.Add(p); pages.Add(p); }
            ShowPage(0);
            Theme.Apply(this);
        }

        Button themeBtn;
        int current;
        void OnThemeChanged() { ShowPage(current); UpdateThemeButton(); }
        void UpdateThemeButton() { themeBtn.Text = Theme.Dark ? "☀  Giao diện sáng" : "☾  Giao diện tối"; }

        // Thêm theo thứ tự từ trên xuống; điều khiển cuối chiếm phần còn lại nếu fill = true.
        static Panel Stack(bool fill, params Control[] items)
        {
            var p = new Panel();
            for (int i = items.Length - 1; i >= 0; i--)
            {
                items[i].Dock = fill && i == items.Length - 1 ? DockStyle.Fill : DockStyle.Top;
                p.Controls.Add(items[i]);
            }
            return p;
        }
        static Label Title(string t) { return new Label { Text = t, Height = 46, Font = new Font("Segoe UI Semibold", 16f) }; }
        static Label Note(string t, int h) { return new Label { Text = t, Height = h, ForeColor = Theme.Muted }; }
        static Panel Gap(int h) { return new Panel { Height = h }; }
        static Button Btn(string t, bool primary, Action a) { return Theme.Btn(t, primary, a); }
        static FlowLayoutPanel Row(params Control[] c)
        {
            var f = new FlowLayoutPanel { Height = 50, WrapContents = false, Padding = new Padding(0, 4, 0, 4) };
            f.Controls.AddRange(c);
            return f;
        }
        static ListView Table(bool check, string[] cols, int[] weights)
        {
            var l = new ListView { View = View.Details, FullRowSelect = true, CheckBoxes = check, BorderStyle = BorderStyle.FixedSingle, ShowItemToolTips = true, HideSelection = false };
            foreach (string c in cols) l.Columns.Add(c);
            l.SizeChanged += (s, e) =>
            {
                int w = l.ClientSize.Width - SystemInformation.VerticalScrollBarWidth, sum = weights.Sum();
                for (int i = 0; i < weights.Length; i++) l.Columns[i].Width = w * weights[i] / sum;
            };
            return l;
        }

        Panel Overview()
        {
            statusTitle = new Label { Dock = DockStyle.Top, Height = 40, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 16f) };
            statusText = new Label { Dock = DockStyle.Fill, ForeColor = Color.White };
            banner = new Panel { Height = 112, Padding = new Padding(20, 16, 20, 12) };
            banner.Controls.Add(statusText); banner.Controls.Add(statusTitle);
            dbState = Note("", 28); dbState.ForeColor = Theme.Ink;
            stats = Note("", 28);
            realtime = new CheckBox { Text = "Bảo vệ thời gian thực (tệp mới, chương trình mới, USB)", Height = 32 };
            holdSus = new CheckBox { Text = "Cách ly cả tệp đáng ngờ trước khi hỏi (tắt nếu hay bị báo nhầm)", Height = 32 };
            autostart = new CheckBox { Text = "Khởi động cùng Windows", Height = 32 };
            autoUpdate = new CheckBox { Text = "Tự động tải và cài phiên bản justAV mới (từ GitHub Releases)", Height = 32 };
            appState = Note("", 28);
            var row = Row(Btn("Quét nhanh", true, () => { ShowPage(1); StartQuick(); }),
                Btn("Cập nhật ngay", false, core.Updater.Now),
                Btn("Khóa cập nhật…", false, AskKey),
                Btn("Nhập danh sách hash…", false, ImportHashes));
            var row2 = Row(Btn("Khóa VirusTotal…", false, AskVtKey), Btn("Kiểm tra phiên bản mới", false, CheckAppUpdate));
            if (!Setup.Installed) row2.Controls.Add(Btn("Cài vào máy này", false, InstallHere));
            return Stack(false, Title("Tổng quan"), banner, Gap(14), dbState, stats, appState, Gap(6), realtime, holdSus, autostart, autoUpdate, Gap(8), row, row2, Gap(8),
                Note("Không phần mềm nào chặn được mọi mã độc. Khi không có antivirus khác, justAV chỉ nhận ra mẫu đã có trong kho và một số dấu hiệu đáng ngờ. Hãy cập nhật Windows và sao lưu dữ liệu quan trọng.", 50));
        }

        Panel ScanPage()
        {
            btnQuick = Btn("Quét nhanh", true, StartQuick);
            btnFolder = Btn("Chọn thư mục…", false, () =>
            {
                using (var d = new FolderBrowserDialog { Description = "Chọn thư mục hoặc ổ đĩa cần quét" })
                    if (d.ShowDialog(this) == DialogResult.OK) StartScan("Quét " + d.SelectedPath, Targets.Walk(d.SelectedPath));
            });
            btnFull = Btn("Quét toàn bộ máy", false, () => StartScan("Quét toàn bộ",
                DriveInfo.GetDrives().Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable)).SelectMany(d => Targets.Walk(d.Name))));
            btnStop = Btn("Dừng", false, () => { if (job != null) job.Cancel(); });
            btnStop.Enabled = false;
            progress = new ProgressBar { Height = 6, Style = ProgressBarStyle.Continuous };
            scanStatus = new Label { Height = 48, Text = "Chưa quét.", Padding = new Padding(0, 6, 0, 0), AutoEllipsis = true };
            found = Table(true, new[] { "Mức độ", "Tên", "Tệp", "Lý do" }, new[] { 14, 22, 36, 28 });
            btnQuar = Btn("Cách ly mục đã chọn", true, QuarantineChecked);
            btnQuar.Enabled = false;
            found.ItemChecked += (s, e) => btnQuar.Enabled = found.CheckedItems.Count > 0;
            return Stack(true, Title("Quét"), Row(btnQuick, btnFolder, btnFull, btnStop), progress, scanStatus,
                Row(btnQuar, Btn("Mở vị trí tệp", false, () =>
                {
                    if (found.SelectedItems.Count > 0) Process.Start("explorer.exe", "/select,\"" + ((ScanResult)found.SelectedItems[0].Tag).Path + "\"");
                })), found);
        }

        Panel QuarantinePage()
        {
            qlist = Table(false, new[] { "Thời gian", "Tên", "Vị trí gốc" }, new[] { 20, 28, 52 });
            return Stack(true, Title("Cách ly"), Note("Tệp ở đây đã bị vô hiệu hóa và không thể chạy.", 28),
                Row(Btn("Khôi phục", false, () => WithQuarantined("Khôi phục và đưa vào danh sách tin cậy {0} tệp? Chỉ làm vậy khi bạn chắc chắn tệp an toàn.",
                        q => { core.Engine.Allow(q.Sha256); core.Quarantine.Restore(q); core.Log("Khôi phục", q.OriginalPath); })),
                    Btn("Xóa vĩnh viễn", false, () => WithQuarantined("Xóa vĩnh viễn {0} tệp? Không thể hoàn tác.",
                        q => { core.Quarantine.Delete(q); core.Log("Xóa vĩnh viễn", q.OriginalPath); }))), qlist);
        }

        static readonly string[] FwFilters = { "Tất cả rule", "Đang bật", "Vào – cho phép", "Vào – chặn", "Ra – cho phép", "Ra – chặn",
            "Chương trình được cho phép", "Đáng chú ý", "Do justAV tạo" };

        Panel FirewallPanel()
        {
            fwTitle = new Label { Dock = DockStyle.Top, Height = 36, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15f) };
            fwText = new Label { Dock = DockStyle.Fill, ForeColor = Color.White };
            fwPower = Btn("Tắt tường lửa", false, TogglePower);
            fwPower.Dock = DockStyle.Fill; fwPower.AutoSize = false; fwPower.MinimumSize = Size.Empty; fwPower.Margin = Padding.Empty;
            var powerBox = new Panel { Dock = DockStyle.Right, Width = 180, Padding = new Padding(10, 12, 0, 14) };
            powerBox.Controls.Add(fwPower);
            fwBanner = new Panel { Height = 92, Padding = new Padding(20, 12, 16, 8) };
            fwBanner.Controls.Add(fwText); fwBanner.Controls.Add(fwTitle); fwBanner.Controls.Add(powerBox); // nút docks trước: chiếm hết chiều cao bên phải

            fwState = Note("", 26);
            fwAlerts = new CheckBox { Text = "Thông báo khi rule tường lửa thay đổi hoặc tường lửa bị tắt", Height = 30 };
            fwFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 220, Margin = new Padding(0, 4, 10, 0) };
            fwFilter.Items.AddRange(FwFilters); fwFilter.SelectedIndex = 1;
            fwFilter.SelectedIndexChanged += (s, e) => fwShown = -1;
            fwSearch = new TextBox { Width = 200, Margin = new Padding(0, 5, 10, 0) };
            fwSearch.TextChanged += (s, e) => fwShown = -1;
            var cue = new Label { Text = "Tìm:", AutoSize = true, Margin = new Padding(0, 9, 4, 0) };
            var actions = Row(Btn("Chặn một chương trình…", true, BlockProgram), Btn("Cho phép một chương trình…", false, AllowProgram),
                Btn("Mở hoặc chặn cổng…", false, PortRule), Btn("Nâng cao…", false, () => Process.Start("wf.msc")));
            fwRules = Table(false, new[] { "Hướng", "Hành động", "Bật", "Tên rule", "Chương trình / dịch vụ", "Giao thức, cổng", "Hồ sơ" }, new[] { 6, 9, 5, 25, 32, 12, 11 });
            fwRules.SelectedIndexChanged += (s, e) => UpdateFwButtons();
            fwRules.DoubleClick += (s, e) => ToggleSelected();
            fwToggle = Btn("Tắt rule đã chọn", false, ToggleSelected);
            fwDelete = Btn("Xóa rule đã chọn", false, DeleteSelected);
            fwChanges = Table(false, new[] { "Thời gian", "Thay đổi" }, new[] { 16, 84 });
            var bottom = Stack(true, Row(fwToggle, fwDelete, new Label { Text = "Mẹo: nhấn đúp vào một rule để bật/tắt nhanh.", AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(4, 9, 0, 0) }),
                new Label { Text = "Thay đổi gần đây", Height = 24, Font = new Font("Segoe UI Semibold", 10f) }, fwChanges);
            bottom.Dock = DockStyle.Bottom; bottom.Height = 50 + 24 + 110;
            var top = Stack(false, Title("Tường lửa"), fwBanner, Gap(8), actions, fwState, fwAlerts, Row(fwFilter, cue, fwSearch, Btn("Làm mới", false, core.Firewall.Now)));
            top.Dock = DockStyle.Top; top.Height = 46 + 92 + 8 + 50 + 26 + 30 + 50;
            fwRules.Dock = DockStyle.Fill;
            var p = new Panel();
            p.Controls.Add(fwRules); p.Controls.Add(bottom); p.Controls.Add(top);
            UpdateFwButtons();
            return p;
        }

        bool FwMatch(FwRule r, int f)
        {
            switch (f)
            {
                case 1: return r.Enabled;
                case 2: return r.Inbound && r.Allow;
                case 3: return r.Inbound && !r.Allow;
                case 4: return !r.Inbound && r.Allow;
                case 5: return !r.Inbound && !r.Allow;
                case 6: return r.Allow && r.Enabled && r.App != "";
                case 7: return r.Risky;
                case 8: return r.MadeByJustAV;
                default: return true;
            }
        }

        void RefreshFirewall()
        {
            var w = core.Firewall;
            bool[] on = w.ProfileOn;
            bool known = on.Length == 3, allOn = known && on.All(b => b), allOff = known && on.All(b => !b);
            fwBanner.BackColor = !known ? Theme.MutedBg : allOn ? Theme.GoodBg : allOff ? Theme.DangerBg : Theme.WarnBg;
            fwTitle.Text = !known ? "Đang đọc tường lửa…" : allOn ? "Tường lửa đang BẬT" : allOff ? "Tường lửa đang TẮT" : "Tường lửa đang tắt ở một số mạng";
            fwText.Text = !known ? "" : allOn ? "Máy được chặn khỏi kết nối lạ từ bên ngoài. Dùng các nút bên dưới để chặn hoặc cho phép từng chương trình."
                : allOff ? "Máy khác trong mạng có thể kết nối thẳng vào máy này. Nên bật lại ngay."
                : "Đang tắt: " + string.Join(", ", new[] { "Domain (mạng công ty)", "Private (mạng nhà)", "Public (mạng công cộng)" }.Where((n, i) => !on[i])) + ". Nên bật lại.";
            fwPower.Text = known && !allOn ? "Bật tường lửa" : "Tắt tường lửa";
            fwPower.Enabled = known && !fwBusy;
            fwState.Text = w.Status;
            if (!pages[FirewallPage].Visible) return;
            int v = w.Version;
            if (v != fwChangesShown)
            {
                fwChangesShown = v;
                fwChanges.BeginUpdate(); fwChanges.Items.Clear();
                foreach (var c in w.Recent)
                    fwChanges.Items.Add(new ListViewItem(new[] { c.When.ToString("dd/MM HH:mm:ss"), c.Text }) { ToolTipText = c.Text, ForeColor = c.Important ? Theme.Danger : Theme.Ink });
                fwChanges.EndUpdate();
            }
            if (v == fwShown) return;
            fwShown = v;
            string q = fwSearch.Text.Trim();
            int f = fwFilter.SelectedIndex;
            var keep = new HashSet<string>(fwRules.SelectedItems.Cast<ListViewItem>().Select(i => ((FwRule)i.Tag).Key));
            var rows = w.Rules.Where(r => FwMatch(r, f) && (q == "" || (r.Name + " " + r.App + " " + r.Service + " " + r.Group + " " + r.Ports).IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0))
                .OrderBy(r => r.MadeByJustAV ? 0 : 1).ThenBy(r => r.Inbound ? 0 : 1).ThenBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            fwRules.BeginUpdate(); fwRules.Items.Clear();
            foreach (var r in rows)
                fwRules.Items.Add(new ListViewItem(new[] { r.DirText, r.ActionText, r.Enabled ? "Có" : "Không", r.Name, r.Target, r.Ports, r.Profiles })
                {
                    Tag = r, Selected = keep.Contains(r.Key),
                    ForeColor = r.Risky ? Theme.Warn : !r.Enabled ? Theme.Muted : !r.Allow ? Theme.Danger : Theme.Ink,
                    ToolTipText = r.Name + (r.Group == "" ? "" : " [" + r.Group + "]") + "\n" + r.Target + "\n" + r.Ports + (r.RemoteAddresses == "" || r.RemoteAddresses == "*" ? "" : "\nĐịa chỉ xa: " + r.RemoteAddresses)
                        + (r.Risky ? "\nĐáng chú ý: cho phép kết nối vào chương trình ở thư mục người dùng hoặc mở mọi cổng." : "")
                });
            fwRules.EndUpdate();
            UpdateFwButtons();
        }

        // ---------- Điều khiển tường lửa ----------
        List<FwRule> SelectedRules() { return fwRules.SelectedItems.Cast<ListViewItem>().Select(i => (FwRule)i.Tag).ToList(); }

        void UpdateFwButtons()
        {
            var sel = SelectedRules();
            fwToggle.Text = sel.Count > 0 && !sel[0].Enabled ? "Bật rule đã chọn" : "Tắt rule đã chọn";
            fwToggle.Enabled = fwDelete.Enabled = sel.Count > 0 && !fwBusy;
        }

        /// <summary>Chạy một thay đổi tường lửa (Windows sẽ hỏi quyền quản trị) ở luồng nền rồi đọc lại rule.</summary>
        void FwDo(string done, Action act)
        {
            if (fwBusy) return;
            fwBusy = true; UpdateFwButtons(); fwPower.Enabled = false;
            UseWaitCursor = true;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err = null; bool cancelled = false;
                try { act(); core.Log("Tường lửa", done); }
                catch (FirewallAdmin.CancelledException) { cancelled = true; }
                catch (Exception ex) { err = ex.Message; core.Log("Tường lửa", "Không thực hiện được: " + done + " – " + ex.Message); }
                try { core.Firewall.RunOnce(true); } catch (Exception) { } // đọc lại; lỗi đọc đã hiện ở dòng trạng thái lần sau
                Ui(() =>
                {
                    fwBusy = false; UseWaitCursor = false; fwShown = fwChangesShown = -1;
                    RefreshFirewall(); UpdateFwButtons();
                    if (err != null) MessageBox.Show(this, "Không thực hiện được:\n" + err, "justAV – Tường lửa", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else if (!cancelled) MessageBox.Show(this, done + ".", "justAV – Tường lửa", MessageBoxButtons.OK, MessageBoxIcon.Information);
                });
            });
        }

        void TogglePower()
        {
            bool[] on = core.Firewall.ProfileOn;
            if (on.Length == 3 && on.All(b => b))
            {
                if (MessageBox.Show(this, "Tắt tường lửa cho mọi mạng?\n\nKhi tắt, máy khác trong cùng mạng (quán cà phê, công ty…) có thể kết nối thẳng vào máy bạn. Chỉ tắt khi cần thử lỗi kết nối, và nhớ BẬT LẠI ngay sau đó.\n\nWindows sẽ hỏi quyền quản trị.",
                    "justAV – Tắt tường lửa", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                FwDo("Đã tắt tường lửa cho mọi mạng", () => FirewallAdmin.SetFirewall(false));
            }
            else FwDo("Đã bật tường lửa cho mọi mạng", () => FirewallAdmin.SetFirewall(true));
        }

        void ToggleSelected()
        {
            var sel = SelectedRules();
            if (sel.Count == 0 || fwBusy) return;
            bool on = !sel[0].Enabled;
            string what = sel.Count == 1 ? "rule \"" + sel[0].Name + "\"" : sel.Count + " rule";
            FwDo((on ? "Đã bật " : "Đã tắt ") + what, () => FirewallAdmin.SetEnabled(sel, on));
        }

        void DeleteSelected()
        {
            var sel = SelectedRules();
            if (sel.Count == 0) return;
            bool foreign = sel.Any(r => !r.MadeByJustAV);
            string q = "Xóa " + (sel.Count == 1 ? "rule \"" + sel[0].Name + "\"" : sel.Count + " rule đã chọn") + "?"
                + (foreign ? "\n\nCó rule do Windows hoặc chương trình khác tạo. Xóa có thể làm chương trình đó không kết nối được và không lấy lại được. Nếu chỉ muốn thử, hãy chọn TẮT thay vì xóa." : "");
            if (MessageBox.Show(this, q, "justAV – Xóa rule", MessageBoxButtons.YesNo, foreign ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            FwDo("Đã xóa " + sel.Count + " rule", () => FirewallAdmin.Delete(sel));
        }

        string PickProgram(string title)
        {
            using (var d = new OpenFileDialog { Title = title, Filter = "Chương trình (*.exe)|*.exe", InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
                return d.ShowDialog(this) == DialogResult.OK ? d.FileName : null;
        }

        /// <summary>Hộp thoại chọn một trong vài lựa chọn bằng chữ dễ hiểu. Trả về chỉ số được chọn hoặc -1.</summary>
        int Choose(string title, string intro, string ok, string[] options, Control extra = null)
        {
            using (var d = new Form { Text = title, ClientSize = new Size(560, 150 + options.Length * 50 + (extra == null ? 0 : extra.Height)), FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterParent, MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Theme.Surface,
                AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var radios = options.Select((o, i) => new RadioButton { Text = o, Height = 50, Checked = i == 0 }).ToArray();
                var items = new List<Control> { Note(intro, 52) };
                items.AddRange(radios);
                if (extra != null) items.Add(extra);
                items.Add(Gap(10));
                items.Add(Row(Btn(ok, true, () => { d.DialogResult = DialogResult.OK; }), Btn("Hủy", false, () => { d.DialogResult = DialogResult.Cancel; })));
                var body = Stack(false, items.ToArray());
                body.Dock = DockStyle.Fill; d.Padding = new Padding(20, 14, 20, 10);
                d.Controls.Add(body);
                Theme.Apply(d);
                if (d.ShowDialog(this) != DialogResult.OK) return -1;
                return Array.FindIndex(radios, r => r.Checked);
            }
        }

        void BlockProgram()
        {
            string exe = PickProgram("Chọn chương trình muốn chặn");
            if (exe == null) return;
            string name = Path.GetFileName(exe);
            int c = Choose("Chặn " + name, exe, "Chặn", new[]
            {
                "Chặn vào Internet (khuyên dùng)\nChương trình không gửi hay nhận dữ liệu qua mạng được nữa.",
                "Chặn máy khác kết nối vào chương trình này",
                "Chặn cả hai chiều"
            });
            if (c < 0) return;
            var rules = new List<string[]>();
            if (c != 1) rules.Add(new[] { "justAV – Chặn " + name + " (ra Internet)", "0", "0", exe, "", "" });
            if (c != 0) rules.Add(new[] { "justAV – Chặn " + name + " (kết nối vào)", "1", "0", exe, "", "" });
            FwDo("Đã chặn " + name, () => FirewallAdmin.AddMany(rules));
        }

        void AllowProgram()
        {
            string exe = PickProgram("Chọn chương trình muốn cho phép");
            if (exe == null) return;
            string name = Path.GetFileName(exe);
            var blocks = core.Firewall.Rules.Where(r => r.MadeByJustAV && !r.Allow && string.Equals(r.App, exe, StringComparison.OrdinalIgnoreCase)).ToList();
            var unblock = new CheckBox { Text = "Gỡ " + blocks.Count + " rule chặn justAV đã tạo cho chương trình này", Height = 34, Checked = true, Visible = blocks.Count > 0 };
            if (blocks.Count == 0) unblock.Height = 0;
            int c = Choose("Cho phép " + name, exe, "Cho phép", new[]
            {
                "Cho phép máy khác kết nối vào chương trình này\nDùng cho game chơi qua mạng LAN, chia sẻ tệp, điều khiển từ xa…",
                "Chỉ gỡ chặn (không thêm rule mới)"
            }, unblock);
            if (c < 0) return;
            if (c == 1 && (blocks.Count == 0 || !unblock.Checked)) { MessageBox.Show(this, "justAV chưa chặn chương trình này, không có gì để gỡ.", "justAV – Tường lửa"); return; }
            FwDo("Đã cho phép " + name, () =>
            {
                if (blocks.Count > 0 && unblock.Checked) FirewallAdmin.Delete(blocks);
                if (c == 0) FirewallAdmin.Add("justAV – Cho phép " + name + " (kết nối vào)", true, true, exe, "", "");
            });
        }

        void PortRule()
        {
            var port = new TextBox { Width = 160, Margin = new Padding(0, 5, 12, 0) };
            var proto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130, Margin = new Padding(0, 4, 0, 0) };
            proto.Items.AddRange(new object[] { "TCP", "UDP", "Cả TCP và UDP" }); proto.SelectedIndex = 0;
            var line = Row(new Label { Text = "Số cổng:", AutoSize = true, Margin = new Padding(0, 9, 6, 0) }, port,
                new Label { Text = "Loại:", AutoSize = true, Margin = new Padding(0, 9, 6, 0) }, proto);
            while (true)
            {
                int c = Choose("Mở hoặc chặn cổng", "Nhập số cổng (ví dụ 8080, nhiều cổng: 80,443, dải cổng: 5000-5010). Nếu không chắc, hãy hỏi người cài đặt phần mềm cần mở cổng.", "Áp dụng", new[]
                {
                    "Mở cổng – cho phép máy khác kết nối vào cổng này",
                    "Chặn kết nối vào cổng này",
                    "Chặn máy này kết nối ra cổng này"
                }, line);
                if (c < 0) return;
                string p = port.Text.Replace(" ", "");
                if (!ValidPorts(p)) { MessageBox.Show(this, "Số cổng không hợp lệ. Cổng là số từ 1 đến 65535.", "justAV – Tường lửa", MessageBoxButtons.OK, MessageBoxIcon.Warning); continue; }
                var protos = proto.SelectedIndex == 2 ? new[] { "TCP", "UDP" } : new[] { (string)proto.SelectedItem };
                string verb = c == 0 ? "Mở cổng" : c == 1 ? "Chặn cổng" : "Chặn ra cổng";
                var rules = protos.Select(pr => new[] { "justAV – " + verb + " " + pr + " " + p, c == 2 ? "0" : "1", c == 0 ? "1" : "0", "", pr, p }).ToList();
                FwDo("Đã " + verb.ToLowerInvariant() + " " + string.Join("/", protos) + " " + p, () => FirewallAdmin.AddMany(rules));
                return;
            }
        }

        static bool ValidPorts(string s)
        {
            if (s == "") return false;
            foreach (string part in s.Split(','))
            {
                string[] r = part.Split('-');
                if (r.Length > 2) return false;
                int a, b;
                if (!int.TryParse(r[0], out a) || a < 1 || a > 65535) return false;
                if (r.Length == 2 && (!int.TryParse(r[1], out b) || b < a || b > 65535)) return false;
            }
            return true;
        }

        Panel LogPage()
        {
            log = Table(false, new[] { "Thời gian", "Sự kiện", "Chi tiết" }, new[] { 20, 22, 58 });
            return Stack(true, Title("Nhật ký"), log);
        }

        public void ShowPage(int n)
        {
            current = n;
            for (int i = 0; i < pages.Count; i++)
            {
                pages[i].Visible = i == n;
                nav[i].BackColor = i == n ? Theme.Accent : Theme.Side;
            }
            if (n == FirewallPage) { fwShown = fwChangesShown = -1; if (fwRules != null) RefreshFirewall(); }
        }

        // ---------- Trạng thái ----------
        void Ui(Action a)
        {
            try { if (IsHandleCreated && !IsDisposed) BeginInvoke(a); }
            catch (InvalidOperationException) { } // cửa sổ vừa đóng
        }
        void OnLogged(string line) { Ui(() => AddLog(line)); }
        void OnDetected(Finding f) { Ui(() => { if (f.Item != null) RefreshQuarantine(); else AddFound(f.Result); }); }

        int avTick; bool otherAv;
        void UpdateState()
        {
            if (avTick++ % 25 == 0) otherAv = Core.HasOtherAntivirus();
            long n = core.Engine.HashCount;
            bool on = core.Monitor != null, thin = n < EnoughHashes && !otherAv, danger = found.Items.Cast<ListViewItem>().Any(i => ((ScanResult)i.Tag).Level == Level.Malicious);
            banner.BackColor = danger ? Theme.DangerBg : on && !thin ? Theme.GoodBg : Theme.WarnBg;
            if (realtime.Checked != on) realtime.Checked = on;
            var until = core.PausedUntil;
            statusTitle.Text = danger ? "Có mã độc chưa xử lý" : !on ? (until != null ? "Bảo vệ đang tạm tắt đến " + until.Value.ToString("HH:mm") : "Bảo vệ thời gian thực đang tắt") : thin ? "Đang giám sát, nhưng thiếu dữ liệu nhận diện" : "Đang giám sát";
            statusText.Text = danger ? "Mở mục Quét để xem và cách ly các tệp này."
                : !on ? "Tệp mới, USB và chương trình mới chạy KHÔNG được kiểm tra. Đánh dấu ô “Bảo vệ thời gian thực” bên dưới để bật lại ngay."
                : thin ? "Máy không có antivirus khác và kho mẫu gần như trống, nên hầu hết mã độc sẽ lọt qua. Nhấn “Khóa cập nhật…” để bật cập nhật liên tục."
                : "Theo dõi Tải xuống, Desktop, Tài liệu, Temp, Startup, USB và các chương trình mới chạy.";
            dbState.Text = "Kho mẫu: " + n.ToString("N0") + " mã độc đã biết   •   " + core.Updater.Status;
            stats.Text = "Đã kiểm tra: " + (core.Monitor == null ? 0 : core.Monitor.Scanned).ToString("N0") + " tệp   •   Antivirus khác: "
                + (otherAv ? "đang bật" : "không có") + (core.Key == "" ? "   •   Chưa có khóa cập nhật" : "")
                + (core.VtKey == "" ? "" : "   •   VirusTotal: " + (core.Cloud.Status == "" ? "đang bật" : core.Cloud.Status));
            RefreshFirewall();
            var pend = core.AppUpdate.Pending;
            appState.Text = "Phiên bản " + Program.Version + "   •   " + core.AppUpdate.Status;
            appState.ForeColor = pend != null ? Theme.Link : Theme.Muted;
            var j = job;
            if (j != null) { Drain(j); scanStatus.Text = "Đã quét " + j.Scanned.ToString("N0") + " tệp…\n" + j.Current; }
        }

        void AskKey()
        {
            using (var d = new Form { Text = "Khóa cập nhật MalwareBazaar", ClientSize = new Size(520, 210), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Theme.Surface, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.Key };
                var body = Stack(false, Note("Đăng ký khóa miễn phí tại trang của abuse.ch rồi dán vào đây. Ứng dụng sẽ tải danh sách mẫu mới mỗi giờ. Khóa được mã hóa theo tài khoản Windows của bạn.", 66), t, Gap(14),
                    Row(Btn("Lưu và cập nhật", true, () => { d.DialogResult = DialogResult.OK; }), Btn("Mở trang đăng ký", false, () => Process.Start("https://auth.abuse.ch/"))));
                body.Dock = DockStyle.Fill; d.Padding = new Padding(20, 16, 20, 10);
                d.Controls.Add(body);
                Theme.Apply(d);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                core.Key = t.Text.Trim();
                core.Updater.Now();
            }
        }

        void AskVtKey()
        {
            using (var d = new Form { Text = "Khóa VirusTotal", ClientSize = new Size(520, 230), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Theme.Surface, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.VtKey };
                var body = Stack(false, Note("Dán khóa API VirusTotal (miễn phí) vào đây. justAV sẽ đối chiếu MÃ HASH của những tệp lạ chưa ký với khoảng 70 chương trình diệt virus trên VirusTotal — bắt được cả mã độc trong crack mà kho nội bộ chưa có. Chỉ mã hash được gửi đi, không gửi nội dung tệp. Khóa được mã hóa theo tài khoản Windows của bạn.", 96), t, Gap(14),
                    Row(Btn("Lưu", true, () => { d.DialogResult = DialogResult.OK; }), Btn("Lấy khóa miễn phí", false, () => Process.Start("https://www.virustotal.com/gui/my-apikey"))));
                body.Dock = DockStyle.Fill; d.Padding = new Padding(20, 16, 20, 10);
                d.Controls.Add(body);
                Theme.Apply(d);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                core.VtKey = t.Text.Trim();
            }
        }

        /// <summary>Hỏi GitHub ngay; có bản mới thì hỏi người dùng có cài không.</summary>
        public void CheckAppUpdate()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                AppRelease r = null; string err = null;
                try { r = core.AppUpdate.Check(); }
                catch (Exception ex) { err = ex.Message; core.AppUpdate.Status = "Không kiểm tra được phiên bản mới: " + ex.Message; }
                Ui(() =>
                {
                    if (err != null) { MessageBox.Show(this, "Không kiểm tra được phiên bản mới:\n" + err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                    if (r == null) { MessageBox.Show(this, "Bạn đang dùng bản mới nhất (" + Program.Version + ").", "justAV"); return; }
                    string notes = r.Notes.Length > 600 ? r.Notes.Substring(0, 600) + "…" : r.Notes;
                    if (MessageBox.Show(this, "Có bản justAV " + r.Version + " (đang dùng " + Program.Version + ").\n\n" + notes + "\n\nTải và cài ngay? justAV sẽ tự khởi động lại.",
                        "justAV – phiên bản mới", MessageBoxButtons.YesNo, MessageBoxIcon.Information) != DialogResult.Yes) return;
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { core.AppUpdate.Install(r); }
                        catch (Exception ex) { Ui(() => MessageBox.Show(this, "Không cập nhật được:\n" + ex.Message, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning)); }
                    });
                });
            });
        }

        void ImportHashes()
        {
            using (var d = new OpenFileDialog { Title = "Chọn danh sách SHA-256 hoặc MD5", Filter = "Danh sách hash|*.txt;*.csv;*.md5;*.zip|Tất cả|*.*" })
                if (d.ShowDialog(this) == DialogResult.OK)
                {
                    string file = d.FileName;
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        string msg;
                        try { long n = core.Engine.Db.Import(file); core.Log("Cập nhật", "Nhập " + n.ToString("N0") + " mẫu từ " + Path.GetFileName(file)); msg = "Đã thêm " + n.ToString("N0") + " mẫu mới."; }
                        catch (Exception ex) { msg = "Không nhập được: " + ex.Message; }
                        Ui(() => MessageBox.Show(this, msg, "justAV"));
                    });
                }
        }

        void InstallHere()
        {
            if (MessageBox.Show(this, "Cài justAV cho tài khoản này và tự khởi động cùng Windows?", "justAV", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                Process.Start(Application.ExecutablePath, "/install");
        }

        // ---------- Quét ----------
        public void StartQuick() { StartScan("Quét nhanh", Targets.Quick()); }

        void StartScan(string name, IEnumerable<string> files)
        {
            if (job != null) return;
            var j = job = new ScanJob(core.Engine);
            foreach (ListViewItem i in found.Items.Cast<ListViewItem>().ToList()) if (!File.Exists(Lp.X(((ScanResult)i.Tag).Path))) i.Remove();
            btnQuick.Enabled = btnFolder.Enabled = btnFull.Enabled = false; btnStop.Enabled = true;
            progress.Style = ProgressBarStyle.Marquee;
            core.Log("Bắt đầu", name);
            new Thread(() =>
            {
                string error = null;
                try { j.Run(files); }
                catch (Exception ex) { error = ex.GetBaseException().Message; }
                Ui(() => EndScan(name, j, error));
            }) { IsBackground = true }.Start();
        }

        void Drain(ScanJob j) { ScanResult r; while (j.Found.TryDequeue(out r)) { threats++; AddFound(r); core.Log(LevelName(r.Level), r.Threat + " – " + r.Path); } }

        void EndScan(string name, ScanJob j, string error)
        {
            Drain(j);
            job = null;
            btnQuick.Enabled = btnFolder.Enabled = btnFull.Enabled = true; btnStop.Enabled = false;
            progress.Style = ProgressBarStyle.Continuous;
            string s = (error != null ? "Quét bị lỗi: " + error + ". " : j.Cancelled ? "Đã dừng. " : "Hoàn tất. ")
                + "Đã quét " + j.Scanned.ToString("N0") + " tệp, phát hiện " + threats + "."
                + (j.Errors > 0 ? " Không đọc được " + j.Errors.ToString("N0") + "." : "")
                + (j.Skipped > 0 ? " Bỏ qua " + j.Skipped.ToString("N0") + " tệp chỉ có trên đám mây." : "")
                + (j.Partial > 0 ? " " + j.Partial.ToString("N0") + " tệp chỉ quét được một phần." : "");
            threats = 0;
            scanStatus.Text = s;
            core.Log(name, s);
            var done = ScanDone; if (done != null) done(s, found.Items.Count);
            Core.TrimMemory();
        }

        static string LevelName(Level l) { return l == Level.Malicious ? "Mã độc" : "Nghi ngờ"; }

        void AddFound(ScanResult r)
        {
            foreach (ListViewItem old in found.Items)
                if (string.Equals(((ScanResult)old.Tag).Path, r.Path, StringComparison.OrdinalIgnoreCase)) { old.Remove(); break; }
            found.Items.Add(new ListViewItem(new[] { LevelName(r.Level), r.Threat, r.Path, r.Detail })
            { Tag = r, Checked = r.Level == Level.Malicious, ForeColor = r.Level == Level.Malicious ? Theme.Danger : Theme.Warn, ToolTipText = r.Path + "\n" + r.Detail });
        }

        void QuarantineChecked()
        {
            var errors = new List<string>();
            foreach (ListViewItem i in found.CheckedItems.Cast<ListViewItem>().ToList())
            {
                var r = (ScanResult)i.Tag;
                try { core.Quarantine.Add(r); core.Log("Đã cách ly", r.Threat + " – " + r.Path); i.Remove(); }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException)) throw;
                    if (!File.Exists(Lp.X(r.Path))) { i.Remove(); continue; }
                    errors.Add(r.Path + ": " + ex.Message); core.Log("Cách ly thất bại", r.Path + " – " + ex.Message);
                }
            }
            btnQuar.Enabled = found.CheckedItems.Count > 0;
            RefreshQuarantine();
            if (errors.Count > 0) MessageBox.Show(this, string.Join("\n\n", errors.Take(5)), "Không cách ly được", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        public void RefreshQuarantine()
        {
            qlist.Items.Clear();
            foreach (var q in core.Quarantine.List())
                qlist.Items.Add(new ListViewItem(new[] { q.When.ToString("dd/MM/yyyy HH:mm"), q.Threat, q.OriginalPath }) { Tag = q, ToolTipText = q.OriginalPath });
        }

        void WithQuarantined(string question, Action<QItem> act)
        {
            var items = qlist.SelectedItems.Cast<ListViewItem>().Select(i => (QItem)i.Tag).ToList();
            if (items.Count == 0) { MessageBox.Show(this, "Hãy chọn tệp trong danh sách trước.", "justAV"); return; }
            if (MessageBox.Show(this, string.Format(question, items.Count), "justAV", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            foreach (var q in items)
                try { act(q); }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException)) throw;
                    MessageBox.Show(this, ex.Message, "justAV");
                }
            RefreshQuarantine();
        }

        // ---------- Nhật ký ----------
        void AddLog(string line)
        {
            string[] p = line.Split('\t');
            if (p.Length < 3) return;
            log.Items.Insert(0, new ListViewItem(p) { ToolTipText = p[2] });
            if (log.Items.Count > 300) log.Items.RemoveAt(300);
        }
        void LoadLog()
        {
            if (!File.Exists(core.LogFile)) return;
            string[] all = File.ReadAllLines(core.LogFile);
            foreach (string l in all.Skip(Math.Max(0, all.Length - 300))) AddLog(l);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            timer.Dispose();
            core.Logged -= OnLogged; core.Detected -= OnDetected; Theme.Changed -= OnThemeChanged;
            if (job != null) job.Cancel();
            base.OnFormClosed(e);
        }
    }
}
