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
        public const int FirewallPage = 3, AdvancedPage = 5, WebPage = 6;
        readonly Core core;
        ScanJob job;
        int threats;

        readonly List<Button> nav = new List<Button>();
        readonly List<Panel> pages = new List<Panel>();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 400 };
        Label statusTitle, statusText, dbState, stats, scanStatus, appState;
        Panel banner;
        CheckBox realtime, holdSus, autostart, autoUpdate, behavior;
        ListView found, qlist, log, fwRules, fwChanges;
        Label fwState, fwTitle, fwText;
        Panel fwBanner;
        Button fwPower, fwToggle, fwDelete;
        bool fwBusy;
        ComboBox fwFilter;
        TextBox fwSearch;
        CheckBox fwAlerts;
        int fwShown = -1, fwChangesShown = -1;
        Button btnQuick, btnFolder, btnFull, btnStop, btnQuar, btnMemory, btnSys;
        ProgressBar progress;
        CheckBox schedScan, webAuto, selfProtect;
        ComboBox schedHours;
        Label schedLast, webState, svcState, amsiState, wscState;
        Button btnService, btnSvcStart, btnAmsi;
        bool webBusy, advBusy;
        ListView webList;
        TextBox webSearch;
        ComboBox webFilter;
        Label webListState;
        List<WebGuard.Entry> webAll = new List<WebGuard.Entry>(), webShown = new List<WebGuard.Entry>();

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
            behavior.Checked = core.Flag("behavior");
            autoUpdate.Checked = core.AppUpdate.AutoInstall;
            autoUpdate.CheckedChanged += (s, e) => core.Set("autoUpdate", autoUpdate.Checked ? "1" : "0");
            fwAlerts.Checked = core.Flag("firewallAlerts");
            fwAlerts.CheckedChanged += (s, e) => core.Set("firewallAlerts", fwAlerts.Checked ? "1" : "0");
            using (var k = Registry.CurrentUser.OpenSubKey(Setup.RunKey)) autostart.Checked = k != null && k.GetValue(Setup.RunName) != null;
            realtime.AutoCheck = false; // tắt phải qua hộp thoại xác nhận
            realtime.Click += (s, e) => { Guard.PauseOrResume(core, this); UpdateState(); };
            holdSus.CheckedChanged += (s, e) =>
            { core.Set("quarantineSuspicious", holdSus.Checked ? "1" : "0"); if (core.Monitor != null) core.Monitor.QuarantineSuspicious = holdSus.Checked; if (core.Behavior != null) core.Behavior.QuarantineSuspicious = holdSus.Checked; };
            behavior.CheckedChanged += (s, e) => { core.Set("behavior", behavior.Checked ? "1" : "0"); if (core.Monitor != null) core.Resume(); };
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
            string[] names = { L.T("Tổng quan", "Overview"), L.T("Quét", "Scan"), L.T("Cách ly", "Quarantine"), L.T("Tường lửa", "Firewall"), L.T("Nhật ký", "Log"), L.T("Nâng cao", "Advanced"), L.T("Web bị chặn", "Blocked websites") };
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
            var author = new Label { Text = L.T("Phiên bản ", "Version ") + Program.Version + L.T("\nTác giả: ", "\nAuthor: ") + Theme.Author, Dock = DockStyle.Bottom, Height = 52,
                ForeColor = Color.FromArgb(170, 182, 198), Font = new Font("Segoe UI", 8.5f), Padding = new Padding(18, 0, 0, 10), TextAlign = ContentAlignment.BottomLeft };
            var langBtn = Theme.NavBtn(L.T("Language: English", "Ngôn ngữ: Tiếng Việt"));
            langBtn.Dock = DockStyle.Bottom; langBtn.Height = 42; langBtn.Font = themeBtn.Font;
            langBtn.Click += (s, e) =>
            {
                if (Scanning) { MessageBox.Show(this, L.T("Hãy đợi quét xong (hoặc bấm Dừng) rồi đổi ngôn ngữ.", "Wait for the scan to finish (or click Stop), then change the language."), "justAV"); return; }
                L.Set(core, !L.En);
            };
            side.Controls.Add(langBtn); side.Controls.Add(themeBtn); side.Controls.Add(author);
            foreach (var p in new[] { Overview(), ScanPage(), QuarantinePage(), FirewallPanel(), LogPage(), AdvancedPanel(), WebListPanel() })
            { p.Dock = DockStyle.Fill; main.Controls.Add(p); pages.Add(p); }
            ShowPage(0);
            Theme.Apply(this);
        }

        Button themeBtn;
        int current;
        public int CurrentPage { get { return current; } }
        void OnThemeChanged() { ShowPage(current); UpdateThemeButton(); }
        void UpdateThemeButton() { themeBtn.Text = Theme.Dark ? L.T("☀  Giao diện sáng", "☀  Light mode") : L.T("☾  Giao diện tối", "☾  Dark mode"); }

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
            realtime = new CheckBox { Text = L.T("Bảo vệ thời gian thực (tệp mới, chương trình mới, USB)", "Real-time protection (new files, new programs, USB)"), Height = 32 };
            holdSus = new CheckBox { Text = L.T("Cách ly cả tệp đáng ngờ trước khi hỏi (tắt nếu hay bị báo nhầm)", "Also quarantine suspicious files before asking (turn off if you get false alarms)"), Height = 32 };
            behavior = new CheckBox { Text = L.T("Chặn hành vi mã độc: mã hóa tống tiền, tự thêm khởi động, xóa bản sao lưu", "Block malware behavior: ransomware encryption, startup persistence, backup deletion"), Height = 32 };
            autostart = new CheckBox { Text = L.T("Khởi động cùng Windows", "Start with Windows"), Height = 32 };
            autoUpdate = new CheckBox { Text = L.T("Tự động tải và cài phiên bản justAV mới (từ GitHub Releases)", "Automatically download and install new justAV versions (from GitHub Releases)"), Height = 32 };
            appState = Note("", 28);
            var row = Row(Btn(L.T("Quét nhanh", "Quick scan"), true, () => { ShowPage(1); StartQuick(); }),
                Btn(L.T("Cập nhật ngay", "Update now"), false, core.Updater.Now),
                Btn(L.T("Khóa cập nhật…", "Update key…"), false, AskKey),
                Btn(L.T("Nhập danh sách hash…", "Import hash list…"), false, ImportHashes));
            var row2 = Row(Btn(L.T("Khóa VirusTotal…", "VirusTotal key…"), false, AskVtKey), Btn(L.T("Kiểm tra phiên bản mới", "Check for new version"), false, CheckAppUpdate));
            if (!Setup.Installed) row2.Controls.Add(Btn(L.T("Cài vào máy này", "Install on this PC"), false, InstallHere));
            return Stack(false, Title(L.T("Tổng quan", "Overview")), banner, Gap(14), dbState, stats, appState, Gap(6), realtime, behavior, holdSus, autostart, autoUpdate, Gap(8), row, row2, Gap(8),
                Note(L.T("Không phần mềm nào chặn được mọi mã độc. Khi không có antivirus khác, justAV chỉ nhận ra mẫu đã có trong kho và một số dấu hiệu đáng ngờ. Hãy cập nhật Windows và sao lưu dữ liệu quan trọng.", "No software stops all malware. Without another antivirus, justAV only recognizes samples already in its database and some suspicious signs. Keep Windows updated and back up important data."), 50));
        }

        Panel ScanPage()
        {
            btnQuick = Btn(L.T("Quét nhanh", "Quick scan"), true, StartQuick);
            btnFolder = Btn(L.T("Chọn thư mục…", "Choose folder…"), false, () =>
            {
                using (var d = new FolderBrowserDialog { Description = L.T("Chọn thư mục hoặc ổ đĩa cần quét", "Choose a folder or drive to scan") })
                    if (d.ShowDialog(this) == DialogResult.OK) StartScan(L.T("Quét ", "Scan ") + d.SelectedPath, Targets.Walk(d.SelectedPath));
            });
            btnFull = Btn(L.T("Quét toàn bộ máy", "Full scan"), false, () => StartScan(L.T("Quét toàn bộ", "Full scan"),
                DriveInfo.GetDrives().Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable)).SelectMany(d => Targets.Walk(d.Name))));
            btnStop = Btn(L.T("Dừng", "Stop"), false, () => { if (job != null) job.Cancel(); });
            btnStop.Enabled = false;
            progress = new ProgressBar { Height = 6, Style = ProgressBarStyle.Continuous };
            scanStatus = new Label { Height = 48, Text = L.T("Chưa quét.", "Not scanned yet."), Padding = new Padding(0, 6, 0, 0), AutoEllipsis = true };
            found = Table(true, new[] { L.T("Mức độ", "Level"), L.T("Tên", "Name"), L.T("Tệp", "File"), L.T("Lý do", "Reason") }, new[] { 14, 22, 36, 28 });
            btnQuar = Btn(L.T("Cách ly mục đã chọn", "Quarantine selected"), true, QuarantineChecked);
            btnQuar.Enabled = false;
            found.ItemChecked += (s, e) => btnQuar.Enabled = found.CheckedItems.Count > 0;
            btnMemory = Btn(L.T("Quét tiến trình, bộ nhớ", "Scan processes, memory"), false, ScanMemory);
            btnSys = Btn(L.T("Quét hệ thống", "System scan"), false, ScanSystem);
            return Stack(true, Title(L.T("Quét", "Scan")), Row(btnQuick, btnFolder, btnFull, btnStop), progress, scanStatus,
                Row(btnQuar, Btn(L.T("Mở vị trí tệp", "Open file location"), false, () =>
                {
                    if (found.SelectedItems.Count > 0) Process.Start("explorer.exe", "/select,\"" + ((ScanResult)found.SelectedItems[0].Tag).Path + "\"");
                }), btnMemory, btnSys), found);
        }

        Panel AdvancedPanel()
        {
            schedScan = new CheckBox { Text = L.T("Tự động quét nhanh trong nền theo lịch", "Run quick scans automatically in the background"), AutoSize = true, Height = 30, Margin = new Padding(0, 6, 4, 0), Checked = core.Get("schedScan", "1") == "1" };
            schedHours = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 140, Margin = new Padding(4, 3, 0, 0) };
            schedHours.Items.AddRange(new object[] { L.T("mỗi 6 giờ", "every 6 hours"), L.T("mỗi 12 giờ", "every 12 hours"), L.T("mỗi 24 giờ", "every 24 hours"), L.T("mỗi 72 giờ", "every 72 hours") });
            int h; if (!int.TryParse(core.Get("schedScanHours", "24"), out h)) h = 24;
            schedHours.SelectedIndex = h <= 6 ? 0 : h <= 12 ? 1 : h <= 24 ? 2 : 3;
            schedScan.CheckedChanged += (s, e) => { core.Set("schedScan", schedScan.Checked ? "1" : "0"); core.Scheduler.Reschedule(); };
            schedHours.SelectedIndexChanged += (s, e) => { core.Set("schedScanHours", new[] { "6", "12", "24", "72" }[Math.Max(0, schedHours.SelectedIndex)]); core.Scheduler.Reschedule(); };
            schedLast = Note("", 26);

            webState = Note("", 44);
            webAuto = new CheckBox { Text = L.T("Tự động tải danh sách chặn web mới mỗi 12 giờ", "Automatically download a fresh web blocklist every 12 hours"), Height = 30, Checked = core.Get("webAuto", "0") == "1" };
            webAuto.CheckedChanged += (s, e) => core.Set("webAuto", webAuto.Checked ? "1" : "0");
            var webRow = Row(Btn(L.T("Cập nhật danh sách chặn web", "Update web blocklist"), false, UpdateWebList),
                Btn(L.T("Bật chặn web (hosts, UAC)", "Enable web blocking (hosts, UAC)"), false, () => ApplyWeb(true)),
                Btn(L.T("Tắt chặn web (hosts, UAC)", "Disable web blocking (hosts, UAC)"), false, () => ApplyWeb(false)));
            webRow.WrapContents = true;

            btnService = Btn("", false, ToggleService);
            btnSvcStart = Btn(L.T("Bật lại dịch vụ (UAC)", "Start service (UAC)"), true, StartService);
            btnAmsi = Btn("", false, ToggleAmsi);
            svcState = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(10, 10, 0, 0) };
            amsiState = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(10, 10, 0, 0) };
            wscState = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(10, 10, 0, 0) };
            var secRow = Row(btnService, btnSvcStart, svcState);
            var amsiRow = Row(btnAmsi, amsiState);
            var wscRow = Row(Btn(L.T("Đăng ký Security Center", "Register with Security Center"), false, () => WscManage(true)),
                Btn(L.T("Hủy đăng ký", "Unregister"), false, () => WscManage(false)), wscState);

            selfProtect = new CheckBox { Text = L.T("Tự khôi phục mục khởi động cùng Windows nếu bị xóa (khi đã cài)", "Restore the Windows startup entry if it is removed (when installed)"), Height = 30, Checked = core.Get("selfProtect", "1") == "1" };
            selfProtect.CheckedChanged += (s, e) => core.Set("selfProtect", selfProtect.Checked ? "1" : "0");

            var p = Stack(false, Title(L.T("Bảo vệ nâng cao", "Advanced protection")),
                new Label { Text = L.T("Quét định kỳ", "Scheduled scans"), Height = 26, Font = new Font("Segoe UI Semibold", 10.5f) },
                Row(schedScan, schedHours), schedLast, Gap(6),
                new Label { Text = L.T("Chặn web độc hại / lừa đảo (DNS qua tệp hosts)", "Block malicious / phishing websites (DNS via the hosts file)"), Height = 26, Font = new Font("Segoe UI Semibold", 10.5f) },
                webState, webRow, Row(Btn(L.T("Xem danh sách web bị chặn", "View blocked websites"), true, () => ShowPage(WebPage))), webAuto,
                Note(L.T("Danh sách lấy từ URLhaus. Nếu đã nhập khóa abuse.ch ở trang Tổng quan, justAV dùng nguồn xuất chính thức; nếu chưa có khóa, dùng bản lọc URLhaus công khai (malware-filter).", "The list comes from URLhaus. If you entered an abuse.ch key on the Overview page, justAV uses the official export; otherwise it uses the public URLhaus filter (malware-filter)."), 44), Gap(6),
                new Label { Text = L.T("Bảo vệ hệ thống", "System protection"), Height = 26, Font = new Font("Segoe UI Semibold", 10.5f) },
                selfProtect, secRow, amsiRow, wscRow,
                Note(L.T("Dịch vụ canh gác và AMSI cần quyền quản trị và sẽ hỏi UAC. Dịch vụ canh gác chạy trước khi đăng nhập và khởi động lại justAV nếu bị tắt. AMSI chặn script PowerShell/VBScript/JScript độc hại trước khi chúng chạy. Windows Security Center có thể cần sản phẩm được Microsoft chứng nhận để hiển thị đầy đủ.", "The watchdog service and AMSI need administrator rights and will ask for UAC. The watchdog service starts before sign-in and restarts justAV if it is stopped. AMSI blocks malicious PowerShell/VBScript/JScript before they run. Windows Security Center may require Microsoft-certified products to show status fully."), 70));
            p.AutoScroll = true;
            return p;
        }

        Panel WebListPanel()
        {
            webListState = Note("", 48);
            webFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 170, Margin = new Padding(0, 4, 10, 0) };
            webFilter.Items.AddRange(new object[] { L.T("Tất cả", "All"), L.T("Đang chặn", "Blocking"), L.T("Chưa áp dụng", "Not applied yet") });
            webFilter.SelectedIndex = 0;
            webFilter.SelectedIndexChanged += (s, e) => FilterWebList();
            webSearch = new TextBox { Width = 260, Margin = new Padding(0, 5, 10, 0) };
            webSearch.TextChanged += (s, e) => FilterWebList();
            webList = Table(false, new[] { L.T("STT", "No."), L.T("Tên miền", "Domain"), L.T("Trạng thái", "Status") }, new[] { 10, 62, 28 });
            // Danh sách có thể tới hàng chục nghìn dòng: chế độ ảo chỉ tạo các dòng đang nhìn thấy.
            webList.VirtualMode = true;
            webList.RetrieveVirtualItem += (s, e) =>
            {
                var d = webShown[e.ItemIndex];
                e.Item = new ListViewItem(new[] { (e.ItemIndex + 1).ToString("N0"), d.Name, d.Blocking ? L.T("Đang chặn", "Blocking") : L.T("Chưa áp dụng", "Not applied yet") });
            };
            return Stack(true, Title(L.T("Web bị chặn", "Blocked websites")), webListState,
                Row(webFilter, new Label { Text = L.T("Tìm:", "Find:"), AutoSize = true, Margin = new Padding(0, 9, 4, 0) }, webSearch, Btn(L.T("Làm mới", "Refresh"), false, LoadWebList)), webList);
        }

        void LoadWebList()
        {
            string err = null;
            try { webAll = WebGuard.LoadEntries(WebGuard.CacheFile(core.DataDir)); }
            catch (IOException ex) { err = ex.Message; }
            catch (UnauthorizedAccessException ex) { err = ex.Message; }
            FilterWebList();
            if (err != null) webListState.Text = L.T("Không đọc được danh sách chặn: ", "Could not read the blocklist: ") + err;
        }

        void FilterWebList()
        {
            string q = webSearch.Text.Trim();
            int f = webFilter.SelectedIndex;
            webShown = webAll.Where(d => (f == 0 || d.Blocking == (f == 1)) && d.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
            if (webShown.Count > 0 && webList.VirtualListSize > 0) webList.EnsureVisible(0);
            webList.SelectedIndices.Clear();
            webList.VirtualListSize = webShown.Count;
            webList.Invalidate();
            int on = webAll.Count(d => d.Blocking), off = webAll.Count - on;
            webListState.Text = webAll.Count == 0
                ? L.T("Chưa có danh sách chặn. Vào trang Nâng cao, bấm “Cập nhật danh sách chặn web”.", "No blocklist yet. On the Advanced page, click “Update web blocklist”.")
                : L.T("Đang chặn: ", "Blocking: ") + on.ToString("N0") + L.T(" • Chưa áp dụng: ", " • Not applied yet: ") + off.ToString("N0") + L.T(" • Đang hiện: ", " • Showing: ") + webShown.Count.ToString("N0")
                    + (off > 0 ? L.T("\nĐể chặn cả mục chưa áp dụng, bấm “Bật chặn web” ở trang Nâng cao.", "\nTo block the entries not applied yet, click “Enable web blocking” on the Advanced page.") : "");
        }

        void RefreshAdvanced()
        {
            if (schedLast == null) return;
            long ticks;
            if (long.TryParse(core.Get("schedScanLast", ""), out ticks) && ticks > 0)
                schedLast.Text = L.T("Lần quét tự động gần nhất: ", "Last automatic scan: ") + new DateTime(ticks, DateTimeKind.Utc).ToLocalTime().ToString("dd/MM/yyyy HH:mm");
            else schedLast.Text = L.T("Chưa có lần quét tự động nào.", "No automatic scan has run yet.");
            int n = 0;
            try { string cache = WebGuard.CacheFile(core.DataDir); if (File.Exists(cache)) n = File.ReadAllLines(cache).Count(l => l.Trim().Length > 0); }
            catch (Exception) { }
            string updated = core.Get("webBlockUpdated", "");
            webState.Text = L.T("Danh sách đệm: ", "Cached list: ") + n.ToString("N0") + L.T(" tên miền", " domains")
                + (updated.Length > 0 ? L.T(" • Cập nhật: ", " • Updated: ") + updated : "")
                + L.T(" • Tệp hosts: ", " • Hosts file: ") + (WebGuard.IsApplied() ? L.T("ĐANG CHẶN", "BLOCKING") : L.T("chưa chặn", "not applied"));
            bool svc = ServiceHost.IsInstalled(), svcOn = svc && ServiceHost.IsRunning(), amsi = AmsiAdmin.IsInstalled(), wsc = SecurityCenter.IsRegistered();
            svcState.Text = !svc ? L.T("chưa cài", "not installed")
                : svcOn ? L.T("đang chạy — tự khởi động lại justAV khi bị tắt", "running — restarts justAV if it is stopped")
                : L.T("ĐANG DỪNG — không tự mở lại justAV", "STOPPED — justAV is not restarted");
            svcState.ForeColor = svc && !svcOn ? Theme.Warn : Theme.Muted;
            btnSvcStart.Visible = svc && !svcOn;
            btnService.Text = svc ? L.T("Gỡ dịch vụ canh gác (UAC)", "Remove watchdog service (UAC)") : L.T("Cài dịch vụ canh gác (UAC)", "Install watchdog service (UAC)");
            amsiState.Text = amsi ? L.T("đã bật — chặn script độc hại trước khi chạy", "enabled — blocks malicious scripts before they run") : L.T("chưa bật", "not enabled");
            btnAmsi.Text = amsi ? L.T("Tắt AMSI (UAC)", "Disable AMSI (UAC)") : L.T("Bật AMSI (UAC)", "Enable AMSI (UAC)");
            wscState.Text = wsc ? L.T("đã đăng ký với Windows Security Center", "registered with Windows Security Center") : L.T("chưa đăng ký", "not registered");
        }

        void UpdateWebList()
        {
            if (webBusy) return;
            webBusy = true;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err = null; int n = 0;
                try { n = core.Web.Refresh(); }
                catch (Exception ex) { err = ex.Message; }
                Ui(() =>
                {
                    webBusy = false; RefreshAdvanced();
                    if (err != null) MessageBox.Show(this, L.T("Không tải được danh sách chặn web:\n", "Could not download the web blocklist:\n") + err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else MessageBox.Show(this, L.T("Đã tải ", "Downloaded ") + n.ToString("N0") + L.T(" tên miền vào danh sách đệm. Bấm “Bật chặn web” để áp dụng vào tệp hosts.", " domains into the cached list. Click “Enable web blocking” to apply it to the hosts file."), "justAV");
                });
            });
        }

        void ApplyWeb(bool on)
        {
            if (webBusy) return;
            webBusy = true;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err = null; bool cancelled = false;
                try
                {
                    if (on)
                    {
                        string cache = WebGuard.CacheFile(core.DataDir);
                        if (!File.Exists(cache)) core.Web.Refresh();
                        WebGuard.ApplyElevated(cache);
                        core.Log(L.T("Chặn web", "Web block"), L.T("Đã áp dụng danh sách chặn vào tệp hosts", "Applied the blocklist to the hosts file"));
                    }
                    else
                    {
                        WebGuard.ClearElevated();
                        core.Log(L.T("Chặn web", "Web block"), L.T("Đã gỡ danh sách chặn khỏi tệp hosts", "Removed the blocklist from the hosts file"));
                    }
                }
                catch (FirewallAdmin.CancelledException) { cancelled = true; }
                catch (Exception ex) { err = ex.Message; }
                Ui(() =>
                {
                    webBusy = false; RefreshAdvanced();
                    if (err != null) MessageBox.Show(this, L.T("Không cập nhật được tệp hosts:\n", "Could not update the hosts file:\n") + err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else if (!cancelled) MessageBox.Show(this, on ? L.T("Đã bật chặn web bằng tệp hosts.", "Web blocking via the hosts file is now ON.") : L.T("Đã tắt chặn web và gỡ danh sách khỏi tệp hosts.", "Web blocking is now OFF and the list was removed from the hosts file."), "justAV");
                });
            });
        }

        void RunPrivileged(string name, Func<int> act, string okText)
        {
            if (advBusy) return;
            advBusy = true;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err = null; bool cancelled = false;
                try
                {
                    int rc = act();
                    if (rc == 1223) cancelled = true;
                    else if (rc != 0) err = L.T("Thao tác không thành công (mã ", "The operation did not succeed (code ") + rc + ").";
                    else core.Log(name, okText);
                }
                catch (Exception ex) { err = ex.Message; }
                Ui(() =>
                {
                    advBusy = false; RefreshAdvanced();
                    if (err != null) MessageBox.Show(this, name + ":\n" + err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else if (!cancelled) MessageBox.Show(this, okText + ".", "justAV");
                });
            });
        }

        void ToggleService()
        {
            bool install = !ServiceHost.IsInstalled();
            RunPrivileged(L.T("Dịch vụ canh gác", "Watchdog service"), () => ServiceHost.Manage(install ? "install" : "uninstall"),
                install ? L.T("Đã cài và chạy dịch vụ canh gác justAV", "Installed and started the justAV watchdog service") : L.T("Đã gỡ dịch vụ canh gác", "Removed the watchdog service"));
        }

        void StartService()
        {
            RunPrivileged(L.T("Dịch vụ canh gác", "Watchdog service"), () => ServiceHost.Manage("start"),
                L.T("Đã bật lại dịch vụ canh gác justAV", "Started the justAV watchdog service"));
        }

        void ToggleAmsi()
        {
            bool install = !AmsiAdmin.IsInstalled();
            if (install && !File.Exists(AmsiAdmin.DllPath()))
            {
                MessageBox.Show(this, L.T("Thiếu tệp JustAV.Amsi.dll cạnh justAV.exe. Hãy tải lại bản phát hành đầy đủ rồi bật AMSI.", "JustAV.Amsi.dll is missing next to justAV.exe. Download the full release and try again."), "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            RunPrivileged(L.T("AMSI", "AMSI"), () => AmsiAdmin.Manage(install ? "install" : "uninstall"),
                install ? L.T("Đã bật AMSI cho PowerShell/VBScript/JScript", "Enabled AMSI for PowerShell/VBScript/JScript") : L.T("Đã tắt AMSI", "Disabled AMSI"));
        }

        void WscManage(bool register)
        {
            RunPrivileged("Windows Security Center", () => SecurityCenter.Manage(register ? "register" : "unregister"),
                register ? L.T("Đã đăng ký justAV với Windows Security Center", "Registered justAV with Windows Security Center") : L.T("Đã hủy đăng ký justAV khỏi Windows Security Center", "Unregistered justAV from Windows Security Center"));
        }

        Panel QuarantinePage()
        {
            qlist = Table(false, new[] { L.T("Thời gian", "Time"), L.T("Tên", "Name"), L.T("Vị trí gốc", "Original location") }, new[] { 20, 28, 52 });
            return Stack(true, Title(L.T("Cách ly", "Quarantine")), Note(L.T("Tệp ở đây đã bị vô hiệu hóa và không thể chạy.", "Files here are disabled and cannot run."), 28),
                Row(Btn(L.T("Khôi phục", "Restore"), false, () => WithQuarantined(L.T("Khôi phục và đưa vào danh sách tin cậy {0} tệp? Chỉ làm vậy khi bạn chắc chắn tệp an toàn.", "Restore and trust {0} file(s)? Only do this if you are sure they are safe."),
                        q => { core.Engine.Allow(q.Sha256); core.Quarantine.Restore(q); core.Log(L.T("Khôi phục", "Restore"), q.OriginalPath); })),
                    Btn(L.T("Xóa vĩnh viễn", "Delete permanently"), false, () => WithQuarantined(L.T("Xóa vĩnh viễn {0} tệp? Không thể hoàn tác.", "Permanently delete {0} file(s)? This cannot be undone."),
                        q => { core.Quarantine.Delete(q); core.Log(L.T("Xóa vĩnh viễn", "Delete permanently"), q.OriginalPath); }))), qlist);
        }

        static string[] FwFilters { get { return new[] { L.T("Tất cả rule", "All rules"), L.T("Đang bật", "Enabled"), L.T("Vào – cho phép", "In – allow"), L.T("Vào – chặn", "In – block"), L.T("Ra – cho phép", "Out – allow"), L.T("Ra – chặn", "Out – block"),
            L.T("Chương trình được cho phép", "Allowed programs"), L.T("Đáng chú ý", "Noteworthy"), L.T("Do justAV tạo", "Created by justAV") }; } }

        Panel FirewallPanel()
        {
            fwTitle = new Label { Dock = DockStyle.Top, Height = 36, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15f) };
            fwText = new Label { Dock = DockStyle.Fill, ForeColor = Color.White };
            fwPower = Btn(L.T("Tắt tường lửa", "Turn firewall off"), false, TogglePower);
            fwPower.Dock = DockStyle.Fill; fwPower.AutoSize = false; fwPower.MinimumSize = Size.Empty; fwPower.Margin = Padding.Empty;
            var powerBox = new Panel { Dock = DockStyle.Right, Width = 180, Padding = new Padding(10, 12, 0, 14) };
            powerBox.Controls.Add(fwPower);
            fwBanner = new Panel { Height = 92, Padding = new Padding(20, 12, 16, 8) };
            fwBanner.Controls.Add(fwText); fwBanner.Controls.Add(fwTitle); fwBanner.Controls.Add(powerBox); // nút docks trước: chiếm hết chiều cao bên phải

            fwState = Note("", 26);
            fwAlerts = new CheckBox { Text = L.T("Thông báo khi rule tường lửa thay đổi hoặc tường lửa bị tắt", "Notify when firewall rules change or the firewall is turned off"), Height = 30 };
            fwFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 220, Margin = new Padding(0, 4, 10, 0) };
            fwFilter.Items.AddRange(FwFilters); fwFilter.SelectedIndex = 1;
            fwFilter.SelectedIndexChanged += (s, e) => fwShown = -1;
            fwSearch = new TextBox { Width = 200, Margin = new Padding(0, 5, 10, 0) };
            fwSearch.TextChanged += (s, e) => fwShown = -1;
            var cue = new Label { Text = L.T("Tìm:", "Find:"), AutoSize = true, Margin = new Padding(0, 9, 4, 0) };
            var actions = Row(Btn(L.T("Chặn một chương trình…", "Block a program…"), true, BlockProgram), Btn(L.T("Cho phép một chương trình…", "Allow a program…"), false, AllowProgram),
                Btn(L.T("Mở hoặc chặn cổng…", "Open or block a port…"), false, PortRule), Btn(L.T("Nâng cao…", "Advanced…"), false, () => Process.Start("wf.msc")));
            fwRules = Table(false, new[] { L.T("Hướng", "Direction"), L.T("Hành động", "Action"), L.T("Bật", "On"), L.T("Tên rule", "Rule name"), L.T("Chương trình / dịch vụ", "Program / service"), L.T("Giao thức, cổng", "Protocol, port"), L.T("Hồ sơ", "Profiles") }, new[] { 6, 9, 5, 25, 32, 12, 11 });
            fwRules.SelectedIndexChanged += (s, e) => UpdateFwButtons();
            fwRules.DoubleClick += (s, e) => ToggleSelected();
            fwToggle = Btn(L.T("Tắt rule đã chọn", "Disable selected rule"), false, ToggleSelected);
            fwDelete = Btn(L.T("Xóa rule đã chọn", "Delete selected rule"), false, DeleteSelected);
            fwChanges = Table(false, new[] { L.T("Thời gian", "Time"), L.T("Thay đổi", "Change") }, new[] { 16, 84 });
            var bottom = Stack(true, Row(fwToggle, fwDelete, new Label { Text = L.T("Mẹo: nhấn đúp vào một rule để bật/tắt nhanh.", "Tip: double-click a rule to toggle it."), AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(4, 9, 0, 0) }),
                new Label { Text = L.T("Thay đổi gần đây", "Recent changes"), Height = 24, Font = new Font("Segoe UI Semibold", 10f) }, fwChanges);
            bottom.Dock = DockStyle.Bottom; bottom.Height = 50 + 24 + 110;
            var top = Stack(false, Title(L.T("Tường lửa", "Firewall")), fwBanner, Gap(8), actions, fwState, fwAlerts, Row(fwFilter, cue, fwSearch, Btn(L.T("Làm mới", "Refresh"), false, core.Firewall.Now)));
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
            fwTitle.Text = !known ? L.T("Đang đọc tường lửa…", "Reading firewall…") : allOn ? L.T("Tường lửa đang BẬT", "Firewall is ON") : allOff ? L.T("Tường lửa đang TẮT", "Firewall is OFF") : L.T("Tường lửa đang tắt ở một số mạng", "Firewall is off for some networks");
            fwText.Text = !known ? "" : allOn ? L.T("Máy được chặn khỏi kết nối lạ từ bên ngoài. Dùng các nút bên dưới để chặn hoặc cho phép từng chương trình.", "This PC is shielded from unknown incoming connections. Use the buttons below to block or allow individual programs.")
                : allOff ? L.T("Máy khác trong mạng có thể kết nối thẳng vào máy này. Nên bật lại ngay.", "Other devices on the network can connect directly to this PC. Turn it back on now.")
                : L.T("Đang tắt: ", "Off for: ") + string.Join(", ", new[] { L.T("Domain (mạng công ty)", "Domain (work network)"), L.T("Private (mạng nhà)", "Private (home network)"), L.T("Public (mạng công cộng)", "Public (public network)") }.Where((n, i) => !on[i])) + L.T(". Nên bật lại.", ". Turn it back on.");
            fwPower.Text = known && !allOn ? L.T("Bật tường lửa", "Turn firewall on") : L.T("Tắt tường lửa", "Turn firewall off");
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
                fwRules.Items.Add(new ListViewItem(new[] { r.DirText, r.ActionText, r.Enabled ? L.T("Có", "Yes") : L.T("Không", "No"), r.Name, r.Target, r.Ports, r.Profiles })
                {
                    Tag = r, Selected = keep.Contains(r.Key),
                    ForeColor = r.Risky ? Theme.Warn : !r.Enabled ? Theme.Muted : !r.Allow ? Theme.Danger : Theme.Ink,
                    ToolTipText = r.Name + (r.Group == "" ? "" : " [" + r.Group + "]") + "\n" + r.Target + "\n" + r.Ports + (r.RemoteAddresses == "" || r.RemoteAddresses == "*" ? "" : L.T("\nĐịa chỉ xa: ", "\nRemote address: ") + r.RemoteAddresses)
                        + (r.Risky ? L.T("\nĐáng chú ý: cho phép kết nối vào chương trình ở thư mục người dùng hoặc mở mọi cổng.", "\nNoteworthy: allows incoming connections to a program in a user folder, or opens all ports.") : "")
                });
            fwRules.EndUpdate();
            UpdateFwButtons();
        }

        // ---------- Điều khiển tường lửa ----------
        List<FwRule> SelectedRules() { return fwRules.SelectedItems.Cast<ListViewItem>().Select(i => (FwRule)i.Tag).ToList(); }

        void UpdateFwButtons()
        {
            var sel = SelectedRules();
            fwToggle.Text = sel.Count > 0 && !sel[0].Enabled ? L.T("Bật rule đã chọn", "Enable selected rule") : L.T("Tắt rule đã chọn", "Disable selected rule");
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
                try { act(); core.Log(L.T("Tường lửa", "Firewall"), done); }
                catch (FirewallAdmin.CancelledException) { cancelled = true; }
                catch (Exception ex) { err = ex.Message; core.Log(L.T("Tường lửa", "Firewall"), L.T("Không thực hiện được: ", "Failed: ") + done + " – " + ex.Message); }
                try { core.Firewall.RunOnce(true); } catch (Exception) { } // đọc lại; lỗi đọc đã hiện ở dòng trạng thái lần sau
                Ui(() =>
                {
                    fwBusy = false; UseWaitCursor = false; fwShown = fwChangesShown = -1;
                    RefreshFirewall(); UpdateFwButtons();
                    if (err != null) MessageBox.Show(this, L.T("Không thực hiện được:\n", "Failed:\n") + err, L.T("justAV – Tường lửa", "justAV – Firewall"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else if (!cancelled) MessageBox.Show(this, done + ".", L.T("justAV – Tường lửa", "justAV – Firewall"), MessageBoxButtons.OK, MessageBoxIcon.Information);
                });
            });
        }

        void TogglePower()
        {
            bool[] on = core.Firewall.ProfileOn;
            if (on.Length == 3 && on.All(b => b))
            {
                if (MessageBox.Show(this, L.T("Tắt tường lửa cho mọi mạng?\n\nKhi tắt, máy khác trong cùng mạng (quán cà phê, công ty…) có thể kết nối thẳng vào máy bạn. Chỉ tắt khi cần thử lỗi kết nối, và nhớ BẬT LẠI ngay sau đó.\n\nWindows sẽ hỏi quyền quản trị.", "Turn off the firewall for all networks?\n\nWhile it is off, other devices on the same network (café, office…) can connect directly to your PC. Only turn it off to troubleshoot connections, and turn it back ON right after.\n\nWindows will ask for administrator permission."),
                    L.T("justAV – Tắt tường lửa", "justAV – Turn firewall off"), MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                FwDo(L.T("Đã tắt tường lửa cho mọi mạng", "Firewall turned off for all networks"), () => FirewallAdmin.SetFirewall(false));
            }
            else FwDo(L.T("Đã bật tường lửa cho mọi mạng", "Firewall turned on for all networks"), () => FirewallAdmin.SetFirewall(true));
        }

        void ToggleSelected()
        {
            var sel = SelectedRules();
            if (sel.Count == 0 || fwBusy) return;
            bool on = !sel[0].Enabled;
            string what = sel.Count == 1 ? "rule \"" + sel[0].Name + "\"" : sel.Count + " rule";
            FwDo((on ? L.T("Đã bật ", "Enabled ") : L.T("Đã tắt ", "Disabled ")) + what, () => FirewallAdmin.SetEnabled(sel, on));
        }

        void DeleteSelected()
        {
            var sel = SelectedRules();
            if (sel.Count == 0) return;
            bool foreign = sel.Any(r => !r.MadeByJustAV);
            string q = L.T("Xóa ", "Delete ") + (sel.Count == 1 ? "rule \"" + sel[0].Name + "\"" : sel.Count + L.T(" rule đã chọn", " selected rules")) + "?"
                + (foreign ? L.T("\n\nCó rule do Windows hoặc chương trình khác tạo. Xóa có thể làm chương trình đó không kết nối được và không lấy lại được. Nếu chỉ muốn thử, hãy chọn TẮT thay vì xóa.", "\n\nSome rules were created by Windows or other programs. Deleting them can stop those programs from connecting, and they cannot be recovered. To experiment, DISABLE instead of deleting.") : "");
            if (MessageBox.Show(this, q, L.T("justAV – Xóa rule", "justAV – Delete rule"), MessageBoxButtons.YesNo, foreign ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            FwDo(L.T("Đã xóa ", "Deleted ") + sel.Count + " rule", () => FirewallAdmin.Delete(sel));
        }

        string PickProgram(string title)
        {
            using (var d = new OpenFileDialog { Title = title, Filter = L.T("Chương trình (*.exe)|*.exe", "Programs (*.exe)|*.exe"), InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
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
                items.Add(Row(Btn(ok, true, () => { d.DialogResult = DialogResult.OK; }), Btn(L.T("Hủy", "Cancel"), false, () => { d.DialogResult = DialogResult.Cancel; })));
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
            string exe = PickProgram(L.T("Chọn chương trình muốn chặn", "Choose the program to block"));
            if (exe == null) return;
            string name = Path.GetFileName(exe);
            int c = Choose(L.T("Chặn ", "Block ") + name, exe, L.T("Chặn", "Block"), new[]
            {
                L.T("Chặn vào Internet (khuyên dùng)\nChương trình không gửi hay nhận dữ liệu qua mạng được nữa.", "Block Internet access (recommended)\nThe program can no longer send or receive data over the network."),
                L.T("Chặn máy khác kết nối vào chương trình này", "Block other devices from connecting to this program"),
                L.T("Chặn cả hai chiều", "Block both directions")
            });
            if (c < 0) return;
            var rules = new List<string[]>();
            if (c != 1) rules.Add(new[] { L.T("justAV – Chặn ", "justAV – Block ") + name + L.T(" (ra Internet)", " (Internet out)"), "0", "0", exe, "", "" });
            if (c != 0) rules.Add(new[] { L.T("justAV – Chặn ", "justAV – Block ") + name + L.T(" (kết nối vào)", " (incoming)"), "1", "0", exe, "", "" });
            FwDo(L.T("Đã chặn ", "Blocked ") + name, () => FirewallAdmin.AddMany(rules));
        }

        void AllowProgram()
        {
            string exe = PickProgram(L.T("Chọn chương trình muốn cho phép", "Choose the program to allow"));
            if (exe == null) return;
            string name = Path.GetFileName(exe);
            var blocks = core.Firewall.Rules.Where(r => r.MadeByJustAV && !r.Allow && string.Equals(r.App, exe, StringComparison.OrdinalIgnoreCase)).ToList();
            var unblock = new CheckBox { Text = L.T("Gỡ ", "Remove ") + blocks.Count + L.T(" rule chặn justAV đã tạo cho chương trình này", " block rule(s) justAV created for this program"), Height = 34, Checked = true, Visible = blocks.Count > 0 };
            if (blocks.Count == 0) unblock.Height = 0;
            int c = Choose(L.T("Cho phép ", "Allow ") + name, exe, L.T("Cho phép", "Allow"), new[]
            {
                L.T("Cho phép máy khác kết nối vào chương trình này\nDùng cho game chơi qua mạng LAN, chia sẻ tệp, điều khiển từ xa…", "Allow other devices to connect to this program\nFor LAN games, file sharing, remote control…"),
                L.T("Chỉ gỡ chặn (không thêm rule mới)", "Only unblock (add no new rule)")
            }, unblock);
            if (c < 0) return;
            if (c == 1 && (blocks.Count == 0 || !unblock.Checked)) { MessageBox.Show(this, L.T("justAV chưa chặn chương trình này, không có gì để gỡ.", "justAV has not blocked this program; nothing to remove."), L.T("justAV – Tường lửa", "justAV – Firewall")); return; }
            FwDo(L.T("Đã cho phép ", "Allowed ") + name, () =>
            {
                if (blocks.Count > 0 && unblock.Checked) FirewallAdmin.Delete(blocks);
                if (c == 0) FirewallAdmin.Add(L.T("justAV – Cho phép ", "justAV – Allow ") + name + L.T(" (kết nối vào)", " (incoming)"), true, true, exe, "", "");
            });
        }

        void PortRule()
        {
            var port = new TextBox { Width = 160, Margin = new Padding(0, 5, 12, 0) };
            var proto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130, Margin = new Padding(0, 4, 0, 0) };
            proto.Items.AddRange(new object[] { "TCP", "UDP", L.T("Cả TCP và UDP", "Both TCP and UDP") }); proto.SelectedIndex = 0;
            var line = Row(new Label { Text = L.T("Số cổng:", "Port:"), AutoSize = true, Margin = new Padding(0, 9, 6, 0) }, port,
                new Label { Text = L.T("Loại:", "Type:"), AutoSize = true, Margin = new Padding(0, 9, 6, 0) }, proto);
            while (true)
            {
                int c = Choose(L.T("Mở hoặc chặn cổng", "Open or block a port"), L.T("Nhập số cổng (ví dụ 8080, nhiều cổng: 80,443, dải cổng: 5000-5010). Nếu không chắc, hãy hỏi người cài đặt phần mềm cần mở cổng.", "Enter a port (e.g. 8080, several: 80,443, a range: 5000-5010). If unsure, ask whoever set up the software that needs the port."), L.T("Áp dụng", "Apply"), new[]
                {
                    L.T("Mở cổng – cho phép máy khác kết nối vào cổng này", "Open port – allow other devices to connect to this port"),
                    L.T("Chặn kết nối vào cổng này", "Block incoming connections to this port"),
                    L.T("Chặn máy này kết nối ra cổng này", "Block this PC from connecting out to this port")
                }, line);
                if (c < 0) return;
                string p = port.Text.Replace(" ", "");
                if (!ValidPorts(p)) { MessageBox.Show(this, L.T("Số cổng không hợp lệ. Cổng là số từ 1 đến 65535.", "Invalid port. A port is a number from 1 to 65535."), L.T("justAV – Tường lửa", "justAV – Firewall"), MessageBoxButtons.OK, MessageBoxIcon.Warning); continue; }
                var protos = proto.SelectedIndex == 2 ? new[] { "TCP", "UDP" } : new[] { (string)proto.SelectedItem };
                string verb = c == 0 ? L.T("Mở cổng", "Open port") : c == 1 ? L.T("Chặn cổng", "Block port") : L.T("Chặn ra cổng", "Block outgoing port");
                var rules = protos.Select(pr => new[] { "justAV – " + verb + " " + pr + " " + p, c == 2 ? "0" : "1", c == 0 ? "1" : "0", "", pr, p }).ToList();
                FwDo(L.T("Đã ", "Done: ") + verb.ToLowerInvariant() + " " + string.Join("/", protos) + " " + p, () => FirewallAdmin.AddMany(rules));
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
            log = Table(false, new[] { L.T("Thời gian", "Time"), L.T("Sự kiện", "Event"), L.T("Chi tiết", "Details") }, new[] { 20, 22, 58 });
            return Stack(true, Title(L.T("Nhật ký", "Log")), log);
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
            if (n == AdvancedPage) RefreshAdvanced();
            if (n == WebPage) LoadWebList();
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
            statusTitle.Text = danger ? L.T("Có mã độc chưa xử lý", "Unhandled malware found") : !on ? (until != null ? L.T("Bảo vệ đang tạm tắt đến ", "Protection paused until ") + until.Value.ToString("HH:mm") : L.T("Bảo vệ thời gian thực đang tắt", "Real-time protection is off")) : thin ? L.T("Đang giám sát, nhưng thiếu dữ liệu nhận diện", "Monitoring, but detection data is missing") : L.T("Đang giám sát", "Monitoring");
            statusText.Text = danger ? L.T("Mở mục Quét để xem và cách ly các tệp này.", "Open Scan to review and quarantine these files.")
                : !on ? L.T("Tệp mới, USB và chương trình mới chạy KHÔNG được kiểm tra. Đánh dấu ô “Bảo vệ thời gian thực” bên dưới để bật lại ngay.", "New files, USB drives and newly started programs are NOT checked. Tick “Real-time protection” below to turn it back on.")
                : thin ? L.T("Máy không có antivirus khác và kho mẫu gần như trống, nên hầu hết mã độc sẽ lọt qua. Nhấn “Khóa cập nhật…” để bật cập nhật liên tục.", "There is no other antivirus and the sample database is almost empty, so most malware will get through. Click “Update key…” to enable continuous updates.")
                : L.T("Theo dõi Tải xuống, Desktop, Tài liệu, Temp, Startup, USB và các chương trình mới chạy.", "Watching Downloads, Desktop, Documents, Temp, Startup, USB drives and newly started programs.");
            dbState.Text = L.T("Kho mẫu: ", "Database: ") + n.ToString("N0") + L.T(" mã độc đã biết   •   ", " known malware   •   ") + core.Updater.Status;
            stats.Text = L.T("Đã kiểm tra: ", "Checked: ") + (core.Monitor == null ? 0 : core.Monitor.Scanned).ToString("N0") + L.T(" tệp   •   Antivirus khác: ", " files   •   Other antivirus: ")
                + (otherAv ? L.T("đang bật", "on") : L.T("không có", "none")) + (core.Key == "" ? L.T("   •   Chưa có khóa cập nhật", "   •   No update key") : "")
                + (core.VtKey == "" ? "" : "   •   VirusTotal: " + (core.Cloud.Status == "" ? L.T("đang bật", "on") : core.Cloud.Status));
            RefreshFirewall();
            var pend = core.AppUpdate.Pending;
            appState.Text = L.T("Phiên bản ", "Version ") + Program.Version + "   •   " + core.AppUpdate.Status;
            appState.ForeColor = pend != null ? Theme.Link : Theme.Muted;
            var j = job;
            if (j != null) { Drain(j); scanStatus.Text = L.T("Đã quét ", "Scanned ") + j.Scanned.ToString("N0") + L.T(" tệp…\n", " files…\n") + j.Current; }
        }

        void AskKey()
        {
            using (var d = new Form { Text = L.T("Khóa cập nhật MalwareBazaar", "MalwareBazaar update key"), ClientSize = new Size(520, 210), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Theme.Surface, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.Key };
                var body = Stack(false, Note(L.T("Đăng ký khóa miễn phí tại trang của abuse.ch rồi dán vào đây. Ứng dụng sẽ tải danh sách mẫu mới mỗi giờ. Khóa được mã hóa theo tài khoản Windows của bạn.", "Register a free key on the abuse.ch site and paste it here. The app downloads new sample lists every hour. The key is encrypted for your Windows account."), 66), t, Gap(14),
                    Row(Btn(L.T("Lưu và cập nhật", "Save and update"), true, () => { d.DialogResult = DialogResult.OK; }), Btn(L.T("Mở trang đăng ký", "Open sign-up page"), false, () => Process.Start("https://auth.abuse.ch/"))));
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
            using (var d = new Form { Text = L.T("Khóa VirusTotal", "VirusTotal key"), ClientSize = new Size(520, 230), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Theme.Surface, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.VtKey };
                var body = Stack(false, Note(L.T("Dán khóa API VirusTotal (miễn phí) vào đây. justAV sẽ đối chiếu MÃ HASH của những tệp lạ chưa ký với khoảng 70 chương trình diệt virus trên VirusTotal — bắt được cả mã độc trong crack mà kho nội bộ chưa có. Chỉ mã hash được gửi đi, không gửi nội dung tệp. Khóa được mã hóa theo tài khoản Windows của bạn.", "Paste your (free) VirusTotal API key here. justAV checks the HASH of unknown unsigned files against about 70 antivirus engines on VirusTotal — catching malware in cracks that the local database does not know yet. Only the hash is sent, never the file content. The key is encrypted for your Windows account."), 96), t, Gap(14),
                    Row(Btn(L.T("Lưu", "Save"), true, () => { d.DialogResult = DialogResult.OK; }), Btn(L.T("Lấy khóa miễn phí", "Get a free key"), false, () => Process.Start("https://www.virustotal.com/gui/my-apikey"))));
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
                catch (Exception ex) { err = ex.Message; core.AppUpdate.Status = L.T("Không kiểm tra được phiên bản mới: ", "Could not check for a new version: ") + ex.Message; }
                Ui(() =>
                {
                    if (err != null) { MessageBox.Show(this, L.T("Không kiểm tra được phiên bản mới:\n", "Could not check for a new version:\n") + err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                    if (r == null) { MessageBox.Show(this, L.T("Bạn đang dùng bản mới nhất (", "You are using the latest version (") + Program.Version + ").", "justAV"); return; }
                    string notes = r.Notes.Length > 600 ? r.Notes.Substring(0, 600) + "…" : r.Notes;
                    if (MessageBox.Show(this, L.T("Có bản justAV ", "justAV ") + r.Version + L.T(" (đang dùng ", " is available (you have ") + Program.Version + ").\n\n" + notes + L.T("\n\nTải và cài ngay? justAV sẽ tự khởi động lại.", "\n\nDownload and install now? justAV will restart."),
                        L.T("justAV – phiên bản mới", "justAV – new version"), MessageBoxButtons.YesNo, MessageBoxIcon.Information) != DialogResult.Yes) return;
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { core.AppUpdate.Install(r); }
                        catch (Exception ex) { Ui(() => MessageBox.Show(this, L.T("Không cập nhật được:\n", "Update failed:\n") + ex.Message, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning)); }
                    });
                });
            });
        }

        void ImportHashes()
        {
            using (var d = new OpenFileDialog { Title = L.T("Chọn danh sách SHA-256 hoặc MD5", "Choose a SHA-256 or MD5 list"), Filter = L.T("Danh sách hash|*.txt;*.csv;*.md5;*.zip|Tất cả|*.*", "Hash lists|*.txt;*.csv;*.md5;*.zip|All files|*.*") })
                if (d.ShowDialog(this) == DialogResult.OK)
                {
                    string file = d.FileName;
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        string msg;
                        try { long n = core.Engine.Db.Import(file); core.Log(L.T("Cập nhật", "Update"), L.T("Nhập ", "Imported ") + n.ToString("N0") + L.T(" mẫu từ ", " samples from ") + Path.GetFileName(file)); msg = L.T("Đã thêm ", "Added ") + n.ToString("N0") + L.T(" mẫu mới.", " new samples."); }
                        catch (Exception ex) { msg = L.T("Không nhập được: ", "Import failed: ") + ex.Message; }
                        Ui(() => MessageBox.Show(this, msg, "justAV"));
                    });
                }
        }

        void InstallHere()
        {
            if (MessageBox.Show(this, L.T("Cài justAV cho tài khoản này và tự khởi động cùng Windows?", "Install justAV for this account and start it with Windows?"), "justAV", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                Process.Start(Application.ExecutablePath, "/install");
        }

        // ---------- Quét ----------
        public void StartQuick() { StartScanInternal(L.T("Quét nhanh", "Quick scan"), Targets.Quick(), "quick"); }
        void ScanMemory() { StartScanInternal(L.T("Quét tiến trình và bộ nhớ", "Process and memory scan"), new string[0], "memory"); }
        void ScanSystem() { StartScanInternal(L.T("Quét hệ thống", "System scan"), new string[0], "system"); }

        void StartScan(string name, IEnumerable<string> files) { StartScanInternal(name, files, null); }

        void StartScanInternal(string name, IEnumerable<string> files, string extra)
        {
            if (job != null) return;
            var j = job = new ScanJob(core.Engine);
            foreach (ListViewItem i in found.Items.Cast<ListViewItem>().ToList()) if (!File.Exists(Lp.X(((ScanResult)i.Tag).Path))) i.Remove();
            btnQuick.Enabled = btnFolder.Enabled = btnFull.Enabled = btnMemory.Enabled = btnSys.Enabled = false; btnStop.Enabled = true;
            progress.Style = ProgressBarStyle.Marquee;
            core.Log(L.T("Bắt đầu", "Start"), name);
            new Thread(() =>
            {
                string error = null;
                try
                {
                    j.Run(files);
                    if (!j.Cancelled) RunExtras(j, extra);
                }
                catch (Exception ex) { error = ex.GetBaseException().Message; }
                Ui(() => EndScan(name, j, error));
            }) { IsBackground = true }.Start();
        }

        void RunExtras(ScanJob j, string extra)
        {
            if (extra == null) return;
            if (extra == "memory" || extra == "quick")
            {
                int processes, regions;
                foreach (var r in MemoryScan.Scan(core.Engine, out processes, out regions)) j.AddExtra(r);
            }
            if (extra == "system" || extra == "quick")
                foreach (var r in SystemScan.Scan(core.Engine)) j.AddExtra(r);
        }

        void Drain(ScanJob j) { ScanResult r; while (j.Found.TryDequeue(out r)) { threats++; AddFound(r); core.Log(LevelName(r.Level), r.Threat + " – " + r.Path); } }

        void EndScan(string name, ScanJob j, string error)
        {
            Drain(j);
            job = null;
            btnQuick.Enabled = btnFolder.Enabled = btnFull.Enabled = btnMemory.Enabled = btnSys.Enabled = true; btnStop.Enabled = false;
            progress.Style = ProgressBarStyle.Continuous;
            string s = (error != null ? L.T("Quét bị lỗi: ", "Scan error: ") + error + ". " : j.Cancelled ? L.T("Đã dừng. ", "Stopped. ") : L.T("Hoàn tất. ", "Done. "))
                + L.T("Đã quét ", "Scanned ") + j.Scanned.ToString("N0") + L.T(" tệp, phát hiện ", " files, found ") + threats + "."
                + (j.Extra > 0 ? L.T(" Đã kiểm tra thêm ", " Also checked ") + j.Extra + L.T(" mục hệ thống/bộ nhớ.", " system/memory items.") : "")
                + (j.Errors > 0 ? L.T(" Không đọc được ", " Could not read ") + j.Errors.ToString("N0") + "." : "")
                + (j.Skipped > 0 ? L.T(" Bỏ qua ", " Skipped ") + j.Skipped.ToString("N0") + L.T(" tệp chỉ có trên đám mây.", " cloud-only files.") : "")
                + (j.Partial > 0 ? " " + j.Partial.ToString("N0") + L.T(" tệp chỉ quét được một phần.", " files only partly scanned.") : "");
            threats = 0;
            scanStatus.Text = s;
            core.Log(name, s);
            var done = ScanDone; if (done != null) done(s, found.Items.Count);
            Core.TrimMemory();
        }

        static string LevelName(Level l) { return l == Level.Malicious ? L.T("Mã độc", "Malware") : L.T("Nghi ngờ", "Suspicious"); }

        void AddFound(ScanResult r)
        {
            foreach (ListViewItem old in found.Items)
                if (string.Equals(((ScanResult)old.Tag).Path, r.Path, StringComparison.OrdinalIgnoreCase)) { old.Remove(); break; }
            found.Items.Add(new ListViewItem(new[] { LevelName(r.Level), r.Threat, r.Path, r.Detail })
            { Tag = r, Checked = r.Level == Level.Malicious && !r.NoFile, ForeColor = r.Level == Level.Malicious ? Theme.Danger : Theme.Warn, ToolTipText = r.Path + "\n" + r.Detail });
        }

        void QuarantineChecked()
        {
            var errors = new List<string>();
            foreach (ListViewItem i in found.CheckedItems.Cast<ListViewItem>().ToList())
            {
                var r = (ScanResult)i.Tag;
                if (r.NoFile) { i.Checked = false; continue; } // phát hiện trong bộ nhớ/registry/hosts: không có tệp để cách ly
                try { core.Quarantine.Add(r); core.Log(L.T("Đã cách ly", "Quarantined"), r.Threat + " – " + r.Path); i.Remove(); }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException)) throw;
                    if (!File.Exists(Lp.X(r.Path))) { i.Remove(); continue; }
                    errors.Add(r.Path + ": " + ex.Message); core.Log(L.T("Cách ly thất bại", "Quarantine failed"), r.Path + " – " + ex.Message);
                }
            }
            btnQuar.Enabled = found.CheckedItems.Count > 0;
            RefreshQuarantine();
            if (errors.Count > 0) MessageBox.Show(this, string.Join("\n\n", errors.Take(5)), L.T("Không cách ly được", "Could not quarantine"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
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
            if (items.Count == 0) { MessageBox.Show(this, L.T("Hãy chọn tệp trong danh sách trước.", "Select files in the list first."), "justAV"); return; }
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
