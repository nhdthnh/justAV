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
        Label fwState;
        ComboBox fwFilter;
        TextBox fwSearch;
        CheckBox fwAlerts;
        int fwShown = -1, fwChangesShown = -1;
        Button btnQuick, btnFolder, btnFull, btnStop, btnQuar;
        ProgressBar progress;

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
            realtime.CheckedChanged += (s, e) => { core.Set("realtime", realtime.Checked ? "1" : "0"); core.SetRealtime(realtime.Checked); UpdateState(); };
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
            ClientSize = new Size(980, 640);
            MinimumSize = new Size(880, 600);
            StartPosition = FormStartPosition.CenterScreen;

            var main = new Panel { Dock = DockStyle.Fill, Padding = new Padding(28, 22, 28, 22) };
            var side = new Panel { Dock = DockStyle.Left, Width = 200, BackColor = Theme.Side };
            Controls.Add(main); Controls.Add(side);
            string[] names = { "Tổng quan", "Quét", "Cách ly", "Tường lửa", "Nhật ký" };
            for (int i = names.Length - 1; i >= 0; i--)
            {
                int n = i;
                var b = new Button { Text = names[i], Dock = DockStyle.Top, Height = 46, FlatStyle = FlatStyle.Flat, ForeColor = Color.White,
                    TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(18, 0, 0, 0), BackColor = Theme.Side };
                b.FlatAppearance.BorderSize = 0;
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(40, 54, 74);
                b.Click += (s, e) => ShowPage(n);
                side.Controls.Add(b); nav.Insert(0, b);
            }
            side.Controls.Add(new Label { Text = "justAV", Dock = DockStyle.Top, Height = 72, ForeColor = Color.White,
                Font = new Font("Segoe UI Semibold", 16f), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(16, 0, 0, 0) });
            foreach (var p in new[] { Overview(), ScanPage(), QuarantinePage(), FirewallPanel(), LogPage() })
            { p.Dock = DockStyle.Fill; main.Controls.Add(p); pages.Add(p); }
            ShowPage(0);
        }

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

        static readonly string[] FwFilters = { "Tất cả rule", "Đang bật", "Vào – cho phép", "Vào – chặn", "Ra – cho phép", "Ra – chặn", "Chương trình được cho phép", "Đáng chú ý" };

        Panel FirewallPanel()
        {
            fwState = Note("", 28); fwState.ForeColor = Theme.Ink;
            fwAlerts = new CheckBox { Text = "Thông báo khi rule tường lửa thay đổi (thêm, xóa, bật, tắt) hoặc tường lửa bị tắt", Height = 32 };
            fwFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 230, Margin = new Padding(0, 4, 10, 0) };
            fwFilter.Items.AddRange(FwFilters); fwFilter.SelectedIndex = 1;
            fwFilter.SelectedIndexChanged += (s, e) => fwShown = -1;
            fwSearch = new TextBox { Width = 220, Margin = new Padding(0, 5, 10, 0) };
            fwSearch.TextChanged += (s, e) => fwShown = -1;
            var cue = new Label { Text = "Tìm:", AutoSize = true, Margin = new Padding(0, 9, 4, 0) };
            fwRules = Table(false, new[] { "Hướng", "Hành động", "Bật", "Tên rule", "Chương trình / dịch vụ", "Giao thức, cổng", "Hồ sơ" }, new[] { 6, 9, 5, 25, 32, 12, 11 });
            fwChanges = Table(false, new[] { "Thời gian", "Thay đổi" }, new[] { 16, 84 });
            var bottom = Stack(true, Gap(8), new Label { Text = "Thay đổi phát hiện từ khi justAV chạy (xem thêm ở Nhật ký)", Height = 26, Font = new Font("Segoe UI Semibold", 10f) }, fwChanges);
            bottom.Dock = DockStyle.Bottom; bottom.Height = 190;
            var top = Stack(false, Title("Tường lửa"), fwState, fwAlerts,
                Row(fwFilter, cue, fwSearch, Btn("Làm mới", false, core.Firewall.Now), Btn("Mở Windows Firewall", false, () => Process.Start("wf.msc"))));
            top.Dock = DockStyle.Top; top.Height = 46 + 28 + 32 + 50;
            fwRules.Dock = DockStyle.Fill;
            var p = new Panel();
            p.Controls.Add(fwRules); p.Controls.Add(bottom); p.Controls.Add(top);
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
                default: return true;
            }
        }

        void RefreshFirewall()
        {
            var w = core.Firewall;
            fwState.Text = "Tường lửa Windows – " + FirewallWatch.ProfileSummary(w.ProfileOn) + "   •   " + w.Status;
            fwState.ForeColor = w.ProfileOn.Any(b => !b) ? Theme.Danger : Theme.Ink;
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
            var rows = w.Rules.Where(r => FwMatch(r, f) && (q == "" || (r.Name + " " + r.App + " " + r.Service + " " + r.Group + " " + r.Ports).IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0))
                .OrderBy(r => r.Inbound ? 0 : 1).ThenBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            fwRules.BeginUpdate(); fwRules.Items.Clear();
            foreach (var r in rows)
                fwRules.Items.Add(new ListViewItem(new[] { r.DirText, r.ActionText, r.Enabled ? "Có" : "Không", r.Name, r.Target, r.Ports, r.Profiles })
                {
                    Tag = r, ForeColor = r.Risky ? Theme.Warn : !r.Enabled ? Theme.Muted : !r.Allow ? Theme.Danger : Theme.Ink,
                    ToolTipText = r.Name + (r.Group == "" ? "" : " [" + r.Group + "]") + "\n" + r.Target + "\n" + r.Ports + (r.RemoteAddresses == "" || r.RemoteAddresses == "*" ? "" : "\nĐịa chỉ xa: " + r.RemoteAddresses)
                        + (r.Risky ? "\nĐáng chú ý: cho phép kết nối vào chương trình ở thư mục người dùng hoặc mở mọi cổng." : "")
                });
            fwRules.EndUpdate();
        }

        Panel LogPage()
        {
            log = Table(false, new[] { "Thời gian", "Sự kiện", "Chi tiết" }, new[] { 20, 22, 58 });
            return Stack(true, Title("Nhật ký"), log);
        }

        public void ShowPage(int n)
        {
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
            banner.BackColor = danger ? Theme.Danger : on && !thin ? Theme.Good : Theme.Warn;
            statusTitle.Text = danger ? "Có mã độc chưa xử lý" : !on ? "Bảo vệ thời gian thực đang tắt" : thin ? "Đang giám sát, nhưng thiếu dữ liệu nhận diện" : "Đang giám sát";
            statusText.Text = danger ? "Mở mục Quét để xem và cách ly các tệp này."
                : !on ? "Tệp mới sẽ không được kiểm tra tự động. Hãy bật lại bên dưới."
                : thin ? "Máy không có antivirus khác và kho mẫu gần như trống, nên hầu hết mã độc sẽ lọt qua. Nhấn “Khóa cập nhật…” để bật cập nhật liên tục."
                : "Theo dõi Tải xuống, Desktop, Tài liệu, Temp, Startup, USB và các chương trình mới chạy.";
            dbState.Text = "Kho mẫu: " + n.ToString("N0") + " mã độc đã biết   •   " + core.Updater.Status;
            stats.Text = "Đã kiểm tra: " + (core.Monitor == null ? 0 : core.Monitor.Scanned).ToString("N0") + " tệp   •   Antivirus khác: "
                + (otherAv ? "đang bật" : "không có") + (core.Key == "" ? "   •   Chưa có khóa cập nhật" : "")
                + (core.VtKey == "" ? "" : "   •   VirusTotal: " + (core.Cloud.Status == "" ? "đang bật" : core.Cloud.Status));
            RefreshFirewall();
            var pend = core.AppUpdate.Pending;
            appState.Text = "Phiên bản " + Program.Version + "   •   " + core.AppUpdate.Status;
            appState.ForeColor = pend != null ? Theme.Accent : Theme.Muted;
            var j = job;
            if (j != null) { Drain(j); scanStatus.Text = "Đã quét " + j.Scanned.ToString("N0") + " tệp…\n" + j.Current; }
        }

        void AskKey()
        {
            using (var d = new Form { Text = "Khóa cập nhật MalwareBazaar", ClientSize = new Size(520, 210), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Color.White, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.Key };
                var body = Stack(false, Note("Đăng ký khóa miễn phí tại trang của abuse.ch rồi dán vào đây. Ứng dụng sẽ tải danh sách mẫu mới mỗi giờ. Khóa được mã hóa theo tài khoản Windows của bạn.", 66), t, Gap(14),
                    Row(Btn("Lưu và cập nhật", true, () => { d.DialogResult = DialogResult.OK; }), Btn("Mở trang đăng ký", false, () => Process.Start("https://auth.abuse.ch/"))));
                body.Dock = DockStyle.Fill; d.Padding = new Padding(20, 16, 20, 10);
                d.Controls.Add(body);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                core.Key = t.Text.Trim();
                core.Updater.Now();
            }
        }

        void AskVtKey()
        {
            using (var d = new Form { Text = "Khóa VirusTotal", ClientSize = new Size(520, 230), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Font = Font, BackColor = Color.White, AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi })
            {
                var t = new TextBox { Dock = DockStyle.Top, UseSystemPasswordChar = true, Text = core.VtKey };
                var body = Stack(false, Note("Dán khóa API VirusTotal (miễn phí) vào đây. justAV sẽ đối chiếu MÃ HASH của những tệp lạ chưa ký với khoảng 70 chương trình diệt virus trên VirusTotal — bắt được cả mã độc trong crack mà kho nội bộ chưa có. Chỉ mã hash được gửi đi, không gửi nội dung tệp. Khóa được mã hóa theo tài khoản Windows của bạn.", 96), t, Gap(14),
                    Row(Btn("Lưu", true, () => { d.DialogResult = DialogResult.OK; }), Btn("Lấy khóa miễn phí", false, () => Process.Start("https://www.virustotal.com/gui/my-apikey"))));
                body.Dock = DockStyle.Fill; d.Padding = new Padding(20, 16, 20, 10);
                d.Controls.Add(body);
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
            core.Logged -= OnLogged; core.Detected -= OnDetected;
            if (job != null) job.Cancel();
            base.OnFormClosed(e);
        }
    }
}
