using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("justAV Setup")]
[assembly: AssemblyProduct("justAV")]
[assembly: AssemblyCompany("ThanhNhuDinh")]
[assembly: AssemblyCopyright("© 2026 ThanhNhuDinh")]

namespace JustAVSetup
{
    // Bộ cài một tệp: bung justAV.exe + hashes.db + sources.txt ra thư mục tạm rồi chạy "justAV.exe /install /lang:vi|en".
    // Có cửa sổ chọn ngôn ngữ (Tiếng Việt / English); /quiet thì cài im lặng, /lang:en để chọn ngôn ngữ khi im lặng.
    static class Setup
    {
        const string Publisher = "ThanhNhuDinh";
        static readonly Color Accent = Color.FromArgb(20, 108, 180), Ink = Color.FromArgb(28, 37, 50), Muted = Color.FromArgb(88, 99, 116);

        static bool en;
        static string T(string vi, string english) { return en ? english : vi; }

        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool quiet = args.Any(a => a.TrimStart('/', '-').Equals("quiet", StringComparison.OrdinalIgnoreCase));
            string lang = args.Where(a => a.StartsWith("/lang:", StringComparison.OrdinalIgnoreCase)).Select(a => a.Substring(6).ToLowerInvariant()).FirstOrDefault();
            en = lang != null ? lang == "en" : CultureInfo.CurrentUICulture.TwoLetterISOLanguageName != "vi";
            string extra = string.Join(" ", args.Where(a => !a.StartsWith("/lang:", StringComparison.OrdinalIgnoreCase)).Select(a => a.Contains(" ") ? "\"" + a + "\"" : a)); // /quiet /key:...
            try
            {
                string tmp = Extract();
                if (quiet) return Run(tmp, extra);
                return Wizard(tmp, extra);
            }
            catch (Exception ex)
            {
                if (!quiet) MessageBox.Show(T("Không cài được justAV: ", "Could not install justAV: ") + ex.Message, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        static string Extract()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "JustAVSetup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(tmp);
            var asm = Assembly.GetExecutingAssembly();
            foreach (string name in new[] { "justAV.exe", "hashes.db", "sources.txt", "JustAV.Amsi.dll" })
                using (var s = asm.GetManifestResourceStream(name))
                {
                    if (s == null) continue;
                    using (var o = File.Create(Path.Combine(tmp, name))) s.CopyTo(o);
                }
            return tmp;
        }

        static int Run(string tmp, string extra)
        {
            var psi = new ProcessStartInfo(Path.Combine(tmp, "justAV.exe"), ("/install /lang:" + (en ? "en" : "vi") + " " + extra).Trim()) { UseShellExecute = false };
            using (var p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
        }

        static int Wizard(string tmp, string extra)
        {
            Version v = AssemblyName.GetAssemblyName(Path.Combine(tmp, "justAV.exe")).Version;
            string version = v.Major + "." + v.Minor + "." + v.Build;
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\justAV");
            int result = 1;

            var f = new Form { ClientSize = new Size(540, 340), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
                StartPosition = FormStartPosition.CenterScreen, Font = new Font("Segoe UI", 10f), BackColor = Color.White, ForeColor = Ink,
                AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi };
            try { f.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch (Exception) { }

            var head = new Panel { Dock = DockStyle.Top, Height = 78, BackColor = Color.FromArgb(22, 32, 46), Padding = new Padding(24, 14, 24, 10) };
            var title = new Label { Dock = DockStyle.Top, Height = 32, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15f) };
            var sub = new Label { Dock = DockStyle.Top, Height = 22, ForeColor = Color.FromArgb(170, 182, 198), Font = new Font("Segoe UI", 9f) };
            head.Controls.Add(sub); head.Controls.Add(title);

            var langLabel = new Label { Location = new Point(24, 96), AutoSize = true };
            var langBox = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(190, 92), Width = 180 };
            langBox.Items.AddRange(new object[] { "Tiếng Việt", "English" });
            langBox.SelectedIndex = en ? 1 : 0;
            var intro = new Label { Location = new Point(24, 136), Size = new Size(492, 66) };
            var where = new Label { Location = new Point(24, 206), Size = new Size(492, 44), ForeColor = Muted };
            var status = new Label { Location = new Point(24, 256), Size = new Size(492, 24), ForeColor = Accent };
            var install = new Button { Size = new Size(130, 36), Location = new Point(250, 290), FlatStyle = FlatStyle.Flat, BackColor = Accent, ForeColor = Color.White };
            install.FlatAppearance.BorderColor = Accent;
            var cancel = new Button { Size = new Size(120, 36), Location = new Point(394, 290), FlatStyle = FlatStyle.Flat, BackColor = Color.White };
            cancel.FlatAppearance.BorderColor = Color.FromArgb(200, 207, 217);
            f.AcceptButton = install; f.CancelButton = cancel;
            f.Controls.AddRange(new Control[] { langLabel, langBox, intro, where, status, install, cancel, head });

            bool done = false;
            Action texts = () =>
            {
                f.Text = T("Cài đặt justAV", "justAV Setup");
                title.Text = "justAV " + version;
                sub.Text = T("Nhà phát hành: ", "Publisher: ") + Publisher;
                langLabel.Text = T("Ngôn ngữ cài đặt:", "Setup language:");
                intro.Text = done ? T("justAV đã được cài và đang chạy ở khay hệ thống (góc phải thanh tác vụ).", "justAV is installed and running in the system tray (bottom-right of the taskbar).")
                    : T("justAV là công cụ kiểm tra mã độc nhẹ, chạy ngầm và tự khởi động cùng Windows. Không cần quyền quản trị.",
                        "justAV is a lightweight malware checker that runs in the background and starts with Windows. No administrator rights needed.");
                where.Text = T("Thư mục cài đặt:\n", "Install folder:\n") + dir;
                install.Text = done ? T("Xong", "Finish") : T("Cài đặt", "Install");
                cancel.Text = T("Hủy", "Cancel");
                cancel.Visible = !done;
            };
            texts();
            langBox.SelectedIndexChanged += (s, e) => { en = langBox.SelectedIndex == 1; texts(); };
            cancel.Click += (s, e) => f.Close();
            install.Click += (s, e) =>
            {
                if (done) { result = 0; f.Close(); return; }
                install.Enabled = cancel.Enabled = langBox.Enabled = false;
                f.UseWaitCursor = true;
                status.Text = T("Đang cài đặt…", "Installing…");
                new Thread(() =>
                {
                    int code; string err = null;
                    try { code = Run(tmp, extra); } catch (Exception ex) { code = 1; err = ex.Message; }
                    f.BeginInvoke((Action)(() =>
                    {
                        f.UseWaitCursor = false;
                        install.Enabled = true;
                        if (code == 0) { done = true; result = 0; status.Text = T("Cài đặt thành công.", "Installation complete."); texts(); return; }
                        cancel.Enabled = langBox.Enabled = true;
                        status.ForeColor = Color.FromArgb(190, 40, 48);
                        status.Text = T("Cài đặt không thành công", "Installation failed") + (err == null ? " (" + code + ")." : ": " + err);
                    }));
                }) { IsBackground = true }.Start();
            };
            Application.Run(f);
            return result;
        }
    }
}
