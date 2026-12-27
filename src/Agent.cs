using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("justAV")]
[assembly: AssemblyProduct("justAV")]
[assembly: AssemblyCompany(JustAV.Setup.Publisher)]
[assembly: AssemblyCopyright("© 2026 " + JustAV.Setup.Publisher)]
[assembly: AssemblyVersion(JustAV.Program.Version + ".0")]
[assembly: AssemblyFileVersion(JustAV.Program.Version + ".0")]

namespace JustAV
{
    static class Program
    {
        /// <summary>Phiên bản ứng dụng (Major.Minor.Build). Tag release trên GitHub phải là "v" + Version.</summary>
        public const string Version = "3.0.5";
        const string ShowName = "justAV.Show", ExitName = "justAV.Exit", MutexName = "justAV.SingleInstance";
        public static string DefaultData
        { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "justAV"); } }

        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string cmd = args.Length == 0 ? "" : args[0].TrimStart('/', '-').ToLowerInvariant();
            bool quiet = args.Any(a => a.TrimStart('/', '-').Equals("quiet", StringComparison.OrdinalIgnoreCase));
            string key = args.Where(a => a.StartsWith("/key:", StringComparison.OrdinalIgnoreCase)).Select(a => a.Substring(5)).FirstOrDefault();
            string lang = args.Where(a => a.StartsWith("/lang:", StringComparison.OrdinalIgnoreCase)).Select(a => a.Substring(6).ToLowerInvariant()).FirstOrDefault();
            if (lang != null) Setup.Lang = lang;
            L.Init(Setup.Lang);
            // Các chế độ chạy nền với quyền quản trị (do chính justAV khởi động lại qua UAC, hoặc dịch vụ do SCM chạy).
            if (cmd == "service")
            {
                if (args.Length >= 2 && (args[1] == "install" || args[1] == "uninstall" || args[1] == "start")) return ServiceHost.Manage(args[1]);
                return ServiceHost.Run();
            }
            if (cmd == "hosts") return WebGuard.Execute(args.Skip(1).ToArray());
            if (cmd == "securitycenter" && args.Length >= 2 && args[1] == "unregister") return SecurityCenter.Unregister();
            if (cmd == "amsi" && args.Length >= 2) return AmsiAdmin.Manage(args[1]);
            if (cmd == "cleanup") return Cleanup.Execute();
            if (cmd == "install" || cmd == "uninstall")
            {
                try { if (cmd == "install") Setup.Install(quiet, key); else Setup.Uninstall(quiet); return 0; }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException)) throw;
                    Directory.CreateDirectory(DefaultData);
                    File.AppendAllText(Path.Combine(DefaultData, "log.txt"), DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss") + "\tSetup\t" + ex.Message + Environment.NewLine);
                    if (!quiet) MessageBox.Show(L.T("Không cài/gỡ được justAV:\n", "Could not install/uninstall justAV:\n") + ex.Message, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 1;
                }
            }
            if (cmd == "fw" && args.Length >= 2) return FirewallAdmin.Execute(args[1]); // chạy với quyền quản trị, xem FirewallAdmin
            if (cmd == "setvtkey" && args.Length >= 2)
            {
                // Đặt khóa VirusTotal (mã hóa DPAPI) cho triển khai im lặng/kiểm thử. Bản đang chạy cần khởi động lại để nhận.
                using (var c = new Core(DefaultData)) c.VtKey = args[1];
                return 0;
            }
            if (cmd == "import" && args.Length >= 3)
            {
                try
                {
                    string outp = Path.GetFullPath(args[2]);
                    Directory.CreateDirectory(Path.GetDirectoryName(outp));
                    using (var db = new HashDb(outp)) db.Import(Path.GetFullPath(args[1]));
                    return 0;
                }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException || ex is InvalidDataException)) throw;
                    return 1;
                }
            }
            bool first;
            using (var mutex = new Mutex(true, MutexName, out first))
            using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, ShowName))
            using (var exit = new EventWaitHandle(false, EventResetMode.AutoReset, ExitName))
            {
                if (!first) { if (cmd != "minimized") show.Set(); return 0; } // dịch vụ khởi động lại ở chế độ ẩn thì không bật cửa sổ
                exit.Reset();
                using (var core = new Core(DefaultData))
                using (var agent = new Agent(core, show, exit))
                {
                    Theme.Init(core.Get("theme", ""));
                    L.Init(core.Get("lang", Setup.Lang));
                    core.SetRealtime(core.Flag("realtime"));
                    core.Updater.Start();
                    core.AppUpdate.Start();
                    core.Firewall.Start();
                    core.Scheduler.Start();
                    core.Web.Start();
                    core.Watchdog.Start();
                    if (cmd != "minimized") agent.Reveal(0);
                    Application.Run(agent);
                }
            }
            return 0;
        }

        /// <summary>Yêu cầu bản đang chạy thoát và chờ nó xong.</summary>
        public static void StopRunning() { StopRunning(ExitName, MutexName); }

        /// <summary>Dùng chung cho bản cũ "Lá Chắn" (LaChanAV.Exit / LaChanAV.SingleInstance).</summary>
        public static void StopRunning(string exitName, string mutexName)
        {
            EventWaitHandle e;
            if (!EventWaitHandle.TryOpenExisting(exitName, out e)) return;
            using (e) e.Set();
            for (int i = 0; i < 75; i++)
            {
                Mutex m;
                if (!Mutex.TryOpenExisting(mutexName, out m)) { Thread.Sleep(300); return; } // chờ tiến trình nhả tệp exe
                m.Dispose();
                Thread.Sleep(200);
            }
            throw new IOException(L.T("justAV đang chạy và không chịu thoát. Hãy thoát từ khay hệ thống rồi thử lại.", "justAV is running and will not exit. Exit it from the system tray and try again."));
        }
    }

    /// <summary>Biểu tượng khay hệ thống. Cửa sổ chính chỉ được tạo khi cần và hủy khi đóng để trả lại RAM.</summary>
    public class Agent : ApplicationContext
    {
        readonly Core core;
        readonly Control ui = new Control();
        readonly NotifyIcon tray = new NotifyIcon();
        readonly System.Windows.Forms.Timer trim = new System.Windows.Forms.Timer { Interval = 15000 };
        readonly Queue<Finding> queue = new Queue<Finding>();
        readonly Icon icon = Theme.AppIcon(false), trayIcon = Theme.AppIcon(true);
        Icon offIcon;
        MenuItem pauseItem;
        readonly RegisteredWaitHandle waitShow, waitExit;
        MainForm form;
        AlertForm alert;
        int lastScanned = -1;

        public Agent(Core core, WaitHandle show, WaitHandle exit)
        {
            this.core = core;
            IntPtr force = ui.Handle; // để chuyển lệnh về luồng giao diện
            tray.Icon = trayIcon; tray.Text = "justAV"; tray.Visible = true;
            tray.DoubleClick += (s, e) => Reveal(0);
            BuildMenu();
            L.Changed += () => Ui(OnLanguageChanged);
            core.ProtectionChanged += () => Ui(() =>
            {
                UpdateTray();
                if (core.Monitor == null)
                    Balloon(L.T("Bảo vệ thời gian thực đang TẮT", "Real-time protection is OFF"), core.PausedUntil != null ? L.T("Tự bật lại lúc ", "Turns back on at ") + core.PausedUntil.Value.ToString("HH:mm") + L.T(". Nhấp phải biểu tượng justAV → Bật lại bảo vệ để bật ngay.", ". Right-click the justAV icon → Resume protection to turn it on now.")
                        : L.T("Tệp mới và USB không được kiểm tra. Nhấp phải biểu tượng justAV → Bật lại bảo vệ.", "New files and USB drives are not checked. Right-click the justAV icon → Resume protection."), ToolTipIcon.Warning, OpenOverview);
            });
            core.Detected += f => Ui(() => { queue.Enqueue(f); NextAlert(); });
            core.BehaviorAlarm += (title, detail) => Ui(() =>
                Balloon(title, detail.Length > 220 ? detail.Substring(0, 220) + "…" : detail, ToolTipIcon.Warning, OpenOverview));
            core.AppUpdate.Available += r => Ui(() =>
            {
                Balloon(L.T("Có phiên bản justAV mới: ", "New justAV version: ") + r.Version, core.AppUpdate.AutoInstall ? L.T("Đang tải và cài đặt…", "Downloading and installing…") : L.T("Mở justAV để cập nhật.", "Open justAV to update."), ToolTipIcon.Info, OpenOverview);
            });
            core.Firewall.Changed += list => Ui(() =>
            {
                if (!core.Flag("firewallAlerts")) return;
                var top = list.FirstOrDefault(c => c.Important) ?? list[0];
                Balloon((top.Important ? L.T("Cảnh báo tường lửa", "Firewall alert") : L.T("Tường lửa thay đổi", "Firewall changed")) + (list.Count > 1 ? " (" + list.Count + L.T(" thay đổi)", " changes)") : ""),
                    top.Text.Length > 200 ? top.Text.Substring(0, 200) + "…" : top.Text, top.Important ? ToolTipIcon.Warning : ToolTipIcon.Info, OpenFirewall);
            });
            if (core.UpdatedFrom != null)
                tray.ShowBalloonTip(8000, L.T("justAV đã được cập nhật", "justAV was updated"), L.T("Từ bản ", "From version ") + core.UpdatedFrom + L.T(" lên ", " to ") + Program.Version + ".", ToolTipIcon.Info);
            // Trả lại RAM sau khi có hoạt động và không có cửa sổ nào mở.
            trim.Tick += (s, e) =>
            {
                int n = core.Monitor == null ? 0 : core.Monitor.Scanned;
                if (form == null && alert == null && n != lastScanned) { lastScanned = n; Core.TrimMemory(); }
            };
            trim.Start();
            UpdateTray();
            waitShow = ThreadPool.RegisterWaitForSingleObject(show, (o, t) => Ui(() => Reveal(0)), null, -1, false);
            waitExit = ThreadPool.RegisterWaitForSingleObject(exit, (o, t) => Ui(Quit), null, -1, true);
        }

        void BuildMenu()
        {
            var old = tray.ContextMenu;
            var menu = new ContextMenu();
            menu.MenuItems.Add(L.T("Mở justAV", "Open justAV"), (s, e) => Reveal(0));
            menu.MenuItems.Add(L.T("Quét nhanh", "Quick scan"), (s, e) => { Reveal(1); form.StartQuick(); });
            menu.MenuItems.Add(L.T("Cập nhật ngay", "Update now"), (s, e) => core.Updater.Now());
            menu.MenuItems.Add(L.T("Kiểm tra phiên bản mới", "Check for new version"), (s, e) => { Reveal(0); form.CheckAppUpdate(); });
            menu.MenuItems.Add("-");
            pauseItem = menu.MenuItems.Add(L.T("Tạm tắt bảo vệ…", "Pause protection…"), (s, e) => Guard.PauseOrResume(core, form != null && form.Visible ? form : null));
            menu.MenuItems.Add(L.T("Thoát (ngừng bảo vệ)…", "Exit (stop protection)…"), (s, e) => { if (Guard.ConfirmExit(form != null && form.Visible ? form : null, form != null && form.Scanning)) Quit(); });
            tray.ContextMenu = menu;
            if (old != null) old.Dispose();
        }

        /// <summary>Đổi ngôn ngữ: dựng lại menu khay và mở lại cửa sổ (nếu đang mở) ở đúng trang.</summary>
        void OnLanguageChanged()
        {
            BuildMenu();
            UpdateTray();
            if (form == null) return;
            int page = form.CurrentPage; bool visible = form.Visible;
            form.Close();
            if (visible) Reveal(page);
        }

        void OpenOverview(object s, EventArgs e) { Reveal(0); }
        void OpenScan(object s, EventArgs e) { Reveal(1); }
        void OpenFirewall(object s, EventArgs e) { Reveal(JustAV.MainForm.FirewallPage); }

        EventHandler balloonClick;
        void Balloon(string title, string text, ToolTipIcon kind, EventHandler click)
        {
            if (balloonClick != null) tray.BalloonTipClicked -= balloonClick;
            balloonClick = click;
            if (click != null) tray.BalloonTipClicked += click;
            tray.ShowBalloonTip(10000, title, text, kind);
        }

        /// <summary>Biểu tượng có X đỏ khi bảo vệ tắt; chữ gợi ý cho biết trạng thái (tối đa 63 ký tự).</summary>
        void UpdateTray()
        {
            bool off = core.Monitor == null;
            if (off && offIcon == null) offIcon = Guard.Disabled(trayIcon);
            tray.Icon = off ? offIcon : trayIcon;
            tray.Text = off ? (core.PausedUntil != null ? L.T("justAV – bảo vệ TẮT đến ", "justAV – protection OFF until ") + core.PausedUntil.Value.ToString("HH:mm") : L.T("justAV – bảo vệ đang TẮT", "justAV – protection is OFF"))
                : form != null && form.Scanning ? L.T("justAV – đang quét…", "justAV – scanning…") : L.T("justAV – đang bảo vệ", "justAV – protecting");
            pauseItem.Text = off ? L.T("Bật lại bảo vệ", "Resume protection") : L.T("Tạm tắt bảo vệ…", "Pause protection…");
        }

        void Ui(Action a)
        {
            try { ui.BeginInvoke(a); }
            catch (InvalidOperationException) { } // đang thoát
        }

        public void Reveal(int page)
        {
            if (form == null)
            {
                form = new MainForm(core) { Icon = icon };
                form.FormClosed += (s, e) => { form.Dispose(); form = null; lastScanned = -1; UpdateTray(); };
                form.HiddenForScan += () =>
                {
                    UpdateTray();
                    Balloon(L.T("justAV vẫn đang quét trong nền", "justAV is still scanning in the background"), L.T("Bạn cứ làm việc bình thường. Nhấn vào đây hoặc nhấn đúp biểu tượng justAV để xem tiến độ.", "Keep working as usual. Click here or double-click the justAV icon to see progress."), ToolTipIcon.Info, OpenScan);
                };
                form.ScanDone += (summary, found) =>
                {
                    UpdateTray();
                    if (form == null || form.Visible) return;
                    if (found > 0) Balloon(L.T("Quét xong: phát hiện ", "Scan finished: found ") + found + L.T(" mục", " item(s)"), L.T("Nhấn vào đây để xem và cách ly.", "Click here to review and quarantine."), ToolTipIcon.Warning, OpenScan);
                    else { Balloon(L.T("Quét xong, không phát hiện mã độc", "Scan finished, no malware found"), summary, ToolTipIcon.Info, OpenScan); var f = form; Ui(() => { if (f == form && !f.Visible) f.Close(); }); } // trả lại RAM
                };
            }
            if (page == 0 && form.Scanning) page = 1;
            form.ShowPage(page);
            form.Show();
            if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
            form.Activate();
        }

        void NextAlert()
        {
            if (alert != null) { alert.SetWaiting(queue.Count); return; }
            if (queue.Count == 0) return;
            alert = new AlertForm(core, queue.Dequeue()) { Icon = icon };
            alert.SetWaiting(queue.Count);
            alert.FormClosed += (s, e) =>
            {
                var a = alert; alert = null;
                if (a.ApplyToAll) while (queue.Count > 0) AlertForm.Apply(core, queue.Dequeue(), a.Choice);
                a.Dispose(); lastScanned = -1;
                if (form != null) form.RefreshQuarantine();
                NextAlert();
            };
            alert.Show();
        }

        void Quit()
        {
            tray.Visible = false;
            if (form != null) { form.Exiting = true; form.Close(); }
            ExitThread();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { waitShow.Unregister(null); waitExit.Unregister(null); trim.Dispose(); tray.Dispose(); ui.Dispose(); if (offIcon != null) offIcon.Dispose(); }
            base.Dispose(disposing);
        }
    }

    public enum Choice { Keep, Trust, Delete }

    /// <summary>Hộp thoại hỏi ý kiến. Không chiếm bàn phím; chưa trả lời thì tệp vẫn nằm trong cách ly.</summary>
    public class AlertForm : Form
    {
        public Choice Choice = Choice.Keep;
        readonly Core core;
        readonly Finding f;
        readonly CheckBox all = new CheckBox { Dock = DockStyle.Top, Height = 30, Visible = false };
        public bool ApplyToAll { get { return all.Visible && all.Checked; } }

        public AlertForm(Core core, Finding f)
        {
            this.core = core; this.f = f;
            bool held = f.Item != null, bad = f.Result.Level == Level.Malicious;
            AutoScaleDimensions = new SizeF(96, 96); AutoScaleMode = AutoScaleMode.Dpi;
            Text = L.T("justAV – cần ý kiến của bạn", "justAV – your decision is needed");
            Font = new Font("Segoe UI", 10f); BackColor = Color.White; ForeColor = Theme.Ink;
            FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = MinimizeBox = false; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.Manual;
            ClientSize = new Size(L.En ? 580 : 500, 290); // chữ tiếng Anh trên nút dài hơn

            var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 14, 20, 12) };
            var why = new Label { Dock = DockStyle.Fill, ForeColor = Theme.Muted, AutoEllipsis = true,
                Text = (bad ? L.T("Mã độc: ", "Malware: ") : L.T("Nghi ngờ (có thể báo nhầm): ", "Suspicious (may be a false alarm): ")) + f.Result.Detail + (f.Error == null ? "" : L.T("\nKhông cách ly được: ", "\nCould not quarantine: ") + f.Error)
                    + (held ? L.T("\nTệp đã bị khóa, không thể chạy. Bạn muốn xử lý thế nào?", "\nThe file is locked and cannot run. What do you want to do?") : L.T("\nTệp vẫn ở vị trí cũ. Bạn muốn xử lý thế nào?", "\nThe file is still in place. What do you want to do?")) };
            var path = new Label { Dock = DockStyle.Top, Height = 44, Text = f.Result.Path, AutoEllipsis = true };
            var name = new Label { Dock = DockStyle.Top, Height = 28, Text = Path.GetFileName(f.Result.Path), Font = new Font("Segoe UI Semibold", 11f), AutoEllipsis = true };
            var row = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, WrapContents = false, Padding = new Padding(0, 6, 0, 0) };
            row.Controls.Add(Theme.Btn(held ? L.T("Giữ cách ly", "Keep quarantined") : L.T("Cách ly", "Quarantine"), true, () => Decide(Choice.Keep)));
            row.Controls.Add(Theme.Btn(held ? L.T("Khôi phục và tin cậy", "Restore and trust") : L.T("Tin cậy tệp này", "Trust this file"), false, () => Decide(Choice.Trust)));
            if (held) row.Controls.Add(Theme.Btn(L.T("Xóa vĩnh viễn", "Delete permanently"), false, () => Decide(Choice.Delete)));
            else row.Controls.Add(Theme.Btn(L.T("Để sau", "Later"), false, Close));
            all.Dock = DockStyle.Bottom;
            body.Controls.Add(why); body.Controls.Add(path); body.Controls.Add(name); body.Controls.Add(all); body.Controls.Add(row);
            var head = new Label { Dock = DockStyle.Top, Height = 46, ForeColor = Color.White, BackColor = bad ? Theme.DangerBg : Theme.WarnBg, TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(16, 0, 0, 0), Font = new Font("Segoe UI Semibold", 12f),
                Text = held ? L.T("Đã cách ly một tệp", "A file was quarantined") + (bad ? L.T(" độc hại", " (malicious)") : L.T(" đáng ngờ", " (suspicious)")) : bad ? L.T("Phát hiện mã độc, chưa cách ly được", "Malware found, could not quarantine") : L.T("Phát hiện tệp đáng ngờ", "Suspicious file found") };
            Controls.Add(body); Controls.Add(head);
            Theme.Apply(this);
        }

        protected override bool ShowWithoutActivation { get { return true; } }
        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            var a = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(a.Right - Width - 12, a.Bottom - Height - 12);
        }

        public void SetWaiting(int n)
        {
            // Chỉ áp dụng hàng loạt cho tệp đã cách ly, để một lần nhấn không làm gì ngoài ý muốn với tệp khác.
            all.Visible = n > 0 && f.Item != null;
            all.Text = L.T("Áp dụng cho ", "Apply to the ") + n + L.T(" cảnh báo còn lại", " remaining alert(s)");
        }

        void Decide(Choice c)
        {
            int n = ApplyToAll ? 2 : 1;
            string q = c == Choice.Delete ? L.T("Xóa vĩnh viễn? Không thể hoàn tác.", "Delete permanently? This cannot be undone.") : c == Choice.Trust && n > 1 ? L.T("Khôi phục và tin cậy TẤT CẢ các tệp đang chờ?", "Restore and trust ALL waiting files?") : null;
            if (q != null && MessageBox.Show(this, q, "justAV", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            Choice = c;
            string err = Apply(core, f, c);
            if (err != null) MessageBox.Show(this, err, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            Close();
        }

        /// <summary>Trả về thông báo lỗi hoặc null.</summary>
        public static string Apply(Core core, Finding f, Choice c)
        {
            try
            {
                if (c == Choice.Trust)
                {
                    core.Engine.Allow(f.Item != null ? f.Item.Sha256 : f.Result.Sha256);
                    if (f.Item != null) core.Quarantine.Restore(f.Item);
                    core.Log(L.T("Tin cậy", "Trusted"), f.Result.Path);
                }
                else if (f.Item == null) { if (c == Choice.Keep) { core.Quarantine.Add(f.Result); core.Log(L.T("Đã cách ly", "Quarantined"), f.Result.Path); } }
                else if (c == Choice.Delete) { core.Quarantine.Delete(f.Item); core.Log(L.T("Xóa vĩnh viễn", "Delete permanently"), f.Result.Path); }
                return null;
            }
            catch (IOException ex) { core.Log(L.T("Lỗi", "Error"), f.Result.Path + " – " + ex.Message); return ex.Message; }
            catch (UnauthorizedAccessException ex) { core.Log(L.T("Lỗi", "Error"), f.Result.Path + " – " + ex.Message); return ex.Message; }
        }
    }

    /// <summary>Cài cho người dùng hiện tại, không cần quyền quản trị.</summary>
    static class Setup
    {
        public const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", RunName = "justAV";
        /// <summary>Tên nhà phát hành hiện ở cột Publisher trong Settings → Apps / Programs and Features.</summary>
        public const string Publisher = "ThanhNhuDinh";

        static string lang;
        /// <summary>Ngôn ngữ cài đặt/gỡ: "vi" hoặc "en". Mặc định: lựa chọn lúc cài, nếu chưa có thì theo ngôn ngữ Windows.</summary>
        public static string Lang
        {
            get
            {
                if (lang == null)
                    using (var k = Registry.CurrentUser.OpenSubKey(UnKey))
                        lang = k == null ? null : k.GetValue("Language") as string;
                if (lang != "vi" && lang != "en") lang = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "vi" ? "vi" : "en";
                return lang;
            }
            set { lang = value == "en" ? "en" : value == "vi" ? "vi" : null; }
        }
        /// <summary>Ghi ngôn ngữ vào mục gỡ cài đặt (nếu đã cài) để hộp thoại gỡ dùng đúng ngôn ngữ.</summary>
        public static void SaveLang(string code)
        {
            lang = code;
            try { using (var k = Registry.CurrentUser.OpenSubKey(UnKey, true)) if (k != null) k.SetValue("Language", code); }
            catch (Exception) { }
        }
        const string UnKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\justAV";
        static string Dir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\justAV"); } }
        static string Exe { get { return Path.Combine(Dir, "justAV.exe"); } }
        static string Link { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "justAV.lnk"); } }
        static string DesktopLink { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "justAV.lnk"); } }
        public static bool Installed { get { return string.Equals(Application.ExecutablePath, Exe, StringComparison.OrdinalIgnoreCase); } }

        public static void Autostart(bool on, string exe)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                if (on) k.SetValue(RunName, "\"" + exe + "\" /minimized"); else k.DeleteValue(RunName, false);
        }

        public static void Install(bool quiet, string key)
        {
            Program.StopRunning();
            RemoveOldLaChan();
            Directory.CreateDirectory(Dir);
            if (!Installed) CopyRetry(Application.ExecutablePath, Exe);
            foreach (string n in new[] { "hashes.db", "sources.txt", AmsiAdmin.DllName })
            {
                string s = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, n);
                if (!File.Exists(s) || Installed) continue;
                try { CopyRetry(s, Path.Combine(Dir, n)); }
                catch (IOException) { if (n != AmsiAdmin.DllName) throw; } // DLL AMSI có thể đang được PowerShell nạp: giữ bản cũ, không chặn cài đặt
                catch (UnauthorizedAccessException) { if (n != AmsiAdmin.DllName) throw; }
            }
            using (var c = new Core(Program.DefaultData)) { if (!string.IsNullOrEmpty(key)) c.Key = key; c.Set("lang", Lang); } // ngôn ngữ chọn lúc cài áp dụng cho ứng dụng
            Autostart(true, Exe);
            using (var k = Registry.CurrentUser.CreateSubKey(UnKey))
            {
                k.SetValue("DisplayName", "justAV"); k.SetValue("DisplayVersion", Program.Version); k.SetValue("DisplayIcon", Exe);
                k.SetValue("InstallLocation", Dir); k.SetValue("UninstallString", "\"" + Exe + "\" /uninstall"); k.SetValue("NoModify", 1); k.SetValue("NoRepair", 1);
                k.SetValue("Publisher", Publisher); k.SetValue("URLInfoAbout", "https://github.com/nhdthnh/justAV");
                k.SetValue("EstimatedSize", (int)(new DirectoryInfo(Dir).GetFiles().Sum(f => f.Length) / 1024), RegistryValueKind.DWord); // KB
                k.SetValue("Language", Lang);
            }
            Shortcut.Create(Link, Exe);
            // Lối tắt Desktop chỉ tạo một lần: người dùng xóa đi thì các lần cập nhật sau không tạo lại.
            using (var k = Registry.CurrentUser.CreateSubKey(UnKey))
                if (k.GetValue("DesktopShortcut") == null)
                {
                    Shortcut.Create(DesktopLink, Exe);
                    k.SetValue("DesktopShortcut", 1);
                }
            Shortcut.RefreshIcons();
            Process.Start(Exe, quiet ? "/minimized" : "");
        }

        /// <summary>Tiến trình vừa thoát có thể còn giữ tệp exe một lúc.</summary>
        static void CopyRetry(string from, string to)
        {
            for (int i = 0; ; i++)
                try { File.Copy(from, to, true); return; }
                catch (IOException) { if (i >= 20) throw; Thread.Sleep(300); }
                catch (UnauthorizedAccessException) { if (i >= 20) throw; Thread.Sleep(300); }
        }

        /// <summary>Gỡ bản cũ tên "Lá Chắn" (LaChanAV) và chuyển dữ liệu của nó (cách ly, khóa, kho hash) sang justAV.</summary>
        static void RemoveOldLaChan()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string oldData = Path.Combine(local, "LaChanAV"), oldDir = Path.Combine(local, @"Programs\LaChanAV");
            Program.StopRunning("LaChanAV.Exit", "LaChanAV.SingleInstance");
            using (var k = Registry.CurrentUser.CreateSubKey(RunKey)) k.DeleteValue("LaChanAV", false);
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\LaChanAV", false);
            string oldLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Lá Chắn Antivirus.lnk");
            if (File.Exists(oldLink)) File.Delete(oldLink);
            if (Directory.Exists(oldData) && !Directory.Exists(Program.DefaultData))
                try { Directory.Move(oldData, Program.DefaultData); }
                catch (IOException) { } // ổ khác/đang dùng: bắt đầu dữ liệu mới
            if (Directory.Exists(oldDir))
                try { Directory.Delete(oldDir, true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
        }

        public static void Uninstall(bool quiet)
        {
            if (!quiet && MessageBox.Show(L.T("Gỡ justAV khỏi máy này?\n\nTệp trong cách ly và nhật ký được giữ lại ở:\n", "Remove justAV from this computer?\n\nQuarantined files and logs are kept in:\n") + Program.DefaultData, "justAV",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Program.StopRunning();
            Autostart(false, null);
            if (Cleanup.Needed) Cleanup.RunElevated(); // gỡ dịch vụ canh gác / AMSI / hosts / Security Center nếu có (một lần UAC)
            Registry.CurrentUser.DeleteSubKeyTree(UnKey, false);
            File.Delete(Link);
            File.Delete(DesktopLink);
            foreach (string n in new[] { "hashes.db", "sources.txt", AmsiAdmin.DllName })
            {
                string f = Path.Combine(Dir, n);
                if (!File.Exists(f)) continue;
                try { File.Delete(f); }
                catch (IOException) { if (n == AmsiAdmin.DllName) AmsiAdmin.DeleteOnReboot(f); else throw; }
                catch (UnauthorizedAccessException) { if (n == AmsiAdmin.DllName) AmsiAdmin.DeleteOnReboot(f); else throw; }
            }
            if (!Installed) { if (File.Exists(Exe)) File.Delete(Exe); if (Directory.Exists(Dir)) Directory.Delete(Dir); return; }
            RemoveRunningExe(Exe, Dir);
        }

        /// <summary>
        /// Exe đang chạy không xóa được nhưng đổi chỗ được: chuyển sang thư mục tạm (Windows dọn sau) rồi xóa thư mục cài đặt.
        /// Không nhờ cmd/ping xóa hộ vì đó là kiểu tự xóa của mã độc, dễ bị antivirus báo nhầm.
        /// </summary>
        public static void RemoveRunningExe(string exe, string dir)
        {
            try
            {
                Environment.CurrentDirectory = Path.GetTempPath(); // thư mục hiện hành thì không xóa được
                File.Move(exe, Path.Combine(Path.GetTempPath(), "justAV-removed-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp"));
                Directory.Delete(dir);
            }
            catch (IOException) { } // còn tệp khác trong thư mục (DLL AMSI chờ khởi động lại): để nguyên
            catch (UnauthorizedAccessException) { }
        }
    }
}
