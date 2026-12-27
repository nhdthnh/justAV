using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>
    /// Lớp giám sát HÀNH VI (bổ sung cho quét theo hash/dấu hiệu): phát hiện mã độc qua việc nó LÀM GÌ,
    /// nên bắt được cả mẫu chưa từng biết. Thuần phòng thủ, chạy user-mode:
    ///   1. Phát hiện mã hóa tống tiền KHÔNG cần tệp mồi — theo dõi thư mục người dùng: hàng loạt tệp bị sửa/xóa
    ///      hoặc bị đổi sang đuôi mã hóa phổ biến; truy thủ phạm bằng Restart Manager rồi dừng và cách ly.
    ///   2. Canh mục tự khởi động — Run/RunOnce (kể cả Wow6432Node, Policies), Startup, Winlogon, AppInit, IFEO.
    ///   3. Canh lệnh phá hoại — xóa shadow copy / tắt khôi phục / tắt Defender / tắt tường lửa / xóa nhật ký /
    ///      tải-chạy bằng LOLBin / đánh cắp thông tin xác thực / tự thêm khởi động... (cảnh báo hoặc chặn).
    /// Giới hạn: không có driver kernel nên là phản ứng, và việc truy ra thủ phạm dựa vào Restart Manager + chữ ký số.
    /// </summary>
    public class Behavior : IDisposable
    {
        readonly Engine engine;
        readonly Quarantine quarantine;
        readonly List<string> folders;
        readonly bool watchCommands;
        readonly ManualResetEvent stop = new ManualResetEvent(false);

        readonly Dictionary<string, FileSystemWatcher> ransomWatch = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        readonly object burstLock = new object();
        readonly List<FileTouch> touches = new List<FileTouch>();
        readonly Dictionary<string, DateTime> lastTouch = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        DateTime lastBurstTrigger = DateTime.MinValue;

        class FileTouch { public DateTime When; public string Path; public bool RansomExt; }
        const int BurstWindowMs = 5000, RansomExtWindowMs = 10000;
        const int BurstFiles = 12, RansomExtFiles = 2;

        HashSet<string> autostartSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> autostartHandled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        HashSet<int> cmdSeen;
        readonly int selfPid = System.Diagnostics.Process.GetCurrentProcess().Id;

        public volatile bool QuarantineSuspicious = true;
        /// <summary>Phát hiện gắn với một tệp (thủ phạm mã hóa, chương trình tự khởi động): đi qua luồng cách ly/hỏi ý kiến.</summary>
        public event Action<Finding> Detected;
        /// <summary>Cảnh báo hành vi không gắn tệp cách ly được (lệnh phá sao lưu...): (tiêu đề, chi tiết).</summary>
        public event Action<string, string> Alarm;
        public event Action<string> Info;

        public Behavior(Engine engine, Quarantine quarantine, List<string> folders) : this(engine, quarantine, folders, true) { }
        public Behavior(Engine engine, Quarantine quarantine, List<string> folders, bool watchCommands)
        { this.engine = engine; this.quarantine = quarantine; this.folders = folders; this.watchCommands = watchCommands; }

        public void Start()
        {
            CleanupLegacyCanaries();
            foreach (string folder in folders)
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                if (string.Equals(folder.TrimEnd('\\'), Targets.Temp, StringComparison.OrdinalIgnoreCase)) continue; // Temp thay đổi liên tục
                WatchRansomwareFolder(folder);
            }
            autostartSeen = Snapshot();
            new Thread(AutostartLoop) { IsBackground = true, Name = "autostart" }.Start();
            if (watchCommands)
            {
                cmdSeen = new HashSet<int>(ProcessUtil.Pids()); // không báo các tiến trình đã chạy từ trước
                new Thread(CommandLoop) { IsBackground = true, Name = "cmdwatch" }.Start();
            }
        }

        // ---------- 1. Phát hiện mã hóa tống tiền (không tạo tệp mồi) ----------
        /// <summary>Các đuôi tệp đặc trưng của mã hóa tống tiền / công cụ mã hóa.</summary>
        static readonly HashSet<string> RansomExt = new HashSet<string>(new[]
        {
            ".locked", ".lockbit", ".encrypted", ".encrypt", ".crypted", ".crypt", ".crypto",
            ".ryk", ".ryuk", ".conti", ".djvu", ".cerber", ".zepto", ".wncry", ".wcry", ".wannacry",
            ".onion", ".wallet", ".ransom", ".phobos", ".babuk", ".blackmatter", ".clop", ".dharma",
            ".hive", ".maze", ".medusa", ".qilin", ".royal", ".stop", ".trp", ".akira", ".avdn",
            ".avos", ".basta", ".devos", ".elbie", ".esx", ".ghost", ".grief", ".grills", ".kraken",
            ".makop", ".ncov", ".noos", ".nox", ".omega", ".psin", ".pysa", ".reddot", ".revil",
            ".sodinokibi", ".syrk", ".tescrypt", ".vgh", ".voo", ".abcd", ".aesir", ".thor", ".odin",
            ".zzzz", ".paym", ".cryptolocker", ".locky", ".sage", ".shield", ".crimar", ".crypz",
            ".filerecovery"
        }, StringComparer.OrdinalIgnoreCase);

        public static bool IsRansomExtension(string path)
        {
            string ext = Path.GetExtension(path);
            return ext.Length > 1 && RansomExt.Contains(ext);
        }

        void WatchRansomwareFolder(string folder)
        {
            try
            {
                var w = new FileSystemWatcher(folder) { IncludeSubdirectories = true, InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                w.Created += (s, e) => OnFileActivity(e.FullPath, true);
                w.Changed += (s, e) => OnFileActivity(e.FullPath, false);
                w.Deleted += (s, e) => OnFileActivity(e.FullPath, false);
                w.Renamed += (s, e) => { OnFileActivity(e.OldFullPath, false); OnFileActivity(e.FullPath, true); };
                w.EnableRaisingEvents = true;
                lock (ransomWatch) ransomWatch[folder] = w;
            }
            catch (Exception ex) { if (!(ex is IOException || ex is ArgumentException || ex is UnauthorizedAccessException)) throw; }
        }

        void OnFileActivity(string path, bool created)
        {
            if (string.IsNullOrEmpty(path) || engine.InDataDir(path) || Engine.InWindows(path)) return;
            string name = Path.GetFileName(path);
            if (name.Length == 0 || name.StartsWith("~$", StringComparison.OrdinalIgnoreCase)
                || name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".part", StringComparison.OrdinalIgnoreCase)) return;
            bool ransomExt = IsRansomExtension(path);
            if (created && !ransomExt) return; // chỉ tính tệp mới khi là đuôi tống tiền; tránh báo nhầm khi giải nén/cài đặt

            string[] paths = null; string reason = null;
            lock (burstLock)
            {
                DateTime now = DateTime.UtcNow;
                DateTime seen;
                if (lastTouch.TryGetValue(path, out seen) && (now - seen).TotalMilliseconds < 400) return; // gộp nhiều lần ghi cùng tệp
                lastTouch[path] = now;
                touches.Add(new FileTouch { When = now, Path = path, RansomExt = ransomExt });
                DateTime cutoff = now.AddMilliseconds(-RansomExtWindowMs);
                if (touches.Count > 512 || (touches.Count > 0 && touches[0].When < cutoff)) touches.RemoveAll(x => x.When < cutoff);
                if (lastTouch.Count > 2000)
                    foreach (string k in lastTouch.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToArray()) lastTouch.Remove(k);

                if ((now - lastBurstTrigger).TotalMilliseconds < 8000) return;
                DateTime burstCut = now.AddMilliseconds(-BurstWindowMs);
                var burst = touches.Where(x => x.When >= burstCut).Select(x => x.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                var ransom = touches.Where(x => x.RansomExt && x.When >= cutoff).Select(x => x.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (ransom.Count >= RansomExtFiles)
                {
                    reason = ransom.Count + L.T(" tệp vừa bị đổi sang đuôi mã hóa (ví dụ ", " files were just renamed to ransomware extensions (e.g. ") + Path.GetFileName(ransom[0]) + ")";
                    paths = ransom.Concat(burst).Distinct(StringComparer.OrdinalIgnoreCase).Take(12).ToArray();
                }
                else if (burst.Count >= BurstFiles)
                {
                    reason = burst.Count + L.T(" tệp bị sửa/đổi tên/xóa hàng loạt trong vài giây", " files modified/renamed/deleted in bulk within seconds");
                    paths = burst.Take(12).ToArray();
                }
                if (paths != null) { lastBurstTrigger = now; touches.Clear(); lastTouch.Clear(); }
            }
            if (paths == null) return;
            string[] picked = paths; string why = reason;
            ThreadPool.QueueUserWorkItem(_ => HandleRansomware(picked, why));
        }

        void HandleRansomware(string[] paths, string reason)
        {
            // Truy thủ phạm: tiến trình đang giữ (hoặc vừa giữ) một trong các tệp vừa bị chạm, qua Restart Manager.
            string culprit = null, signedRelated = null;
            foreach (string path in paths)
            {
                foreach (int pid in ProcessUtil.UsingFile(path))
                {
                    if (pid == selfPid || pid <= 4) continue;
                    string exe = ProcessUtil.PathOf(pid);
                    if (exe == null || Engine.InWindows(exe) || engine.InDataDir(exe)) continue;
                    if (Signature.IsTrusted(exe)) { if (signedRelated == null) signedRelated = exe; }
                    else { culprit = exe; break; }
                }
                if (culprit != null) break;
            }
            if (culprit == null) culprit = signedRelated;

            string detail = L.T("Nhiều tệp trong thư mục người dùng vừa thay đổi bất thường: ", "Many files in user folders were just changed abnormally: ") + reason;
            // Chỉ tự cách ly khi thủ phạm là tệp chưa ký số, ngoài thư mục Windows (tránh tắt nhầm chương trình hợp lệ).
            if (culprit != null && !Signature.IsTrusted(culprit))
            {
                var r = new ScanResult { Path = culprit, Sha256 = SafeHash(culprit), Level = Level.Malicious, Threat = "Behavior.MaHoaTongTien",
                    Detail = L.T("Nghi mã hóa tống tiền: chương trình này đang sửa/đổi tên hàng loạt tệp. ", "Suspected ransomware: this program is modifying/renaming files in bulk. ") + detail };
                QItem item = null; string error = null;
                try { item = quarantine.Add(r); }
                catch (IOException ex) { error = ex.Message; }
                catch (UnauthorizedAccessException ex) { error = ex.Message; }
                var h = Detected; if (h != null) h(new Finding { Result = r, Item = item, Error = error });
            }
            else
            {
                // Không truy được thủ phạm an toàn: báo động to, kèm các tiến trình mới chạy đáng ngờ.
                string suspects = RecentUnsigned();
                var a = Alarm; if (a != null) a(L.T("Cảnh báo: nghi mã hóa tống tiền", "Warning: suspected ransomware"),
                    detail + (culprit != null ? L.T("\nChương trình liên quan (đã ký số, không tự tắt): ", "\nRelated program (signed, not auto-stopped): ") + culprit : "")
                    + (suspects != "" ? L.T("\nCác chương trình mới chạy đáng ngờ: ", "\nRecently started suspicious programs: ") + suspects : "")
                    + L.T("\nHãy ngắt mạng và kiểm tra ngay.", "\nDisconnect from the network and check immediately."));
            }
        }

        // Dọn các tệp mồi ẩn của bản 2.8.0 trở về trước (không tạo lại nữa) để không còn tệp lạ trên Desktop/Documents/Downloads.
        static readonly string[] LegacyCanaryNames = { "~$0_justAV_backup.docx", "~$justAV_accounts.xlsx", "zzz_justAV_vault.pdf" };
        const string LegacyCanaryHeader = "justAV ransomware canary";

        void CleanupLegacyCanaries()
        {
            foreach (string folder in folders)
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                foreach (string name in LegacyCanaryNames)
                {
                    string path = Path.Combine(folder, name);
                    try
                    {
                        if (!File.Exists(Lp.X(path))) continue;
                        var fi = new FileInfo(Lp.X(path));
                        if (fi.Length > 4096) continue;
                        string text = File.ReadAllText(Lp.X(path), System.Text.Encoding.ASCII);
                        if (text.IndexOf(LegacyCanaryHeader, StringComparison.Ordinal) < 0) continue;
                        File.SetAttributes(Lp.X(path), FileAttributes.Normal);
                        File.Delete(Lp.X(path));
                    }
                    catch (Exception ex) { if (!(ex is IOException || ex is UnauthorizedAccessException)) throw; }
                }
            }
        }

        string RecentUnsigned()
        {
            var list = new List<string>();
            foreach (int pid in ProcessUtil.Pids())
            {
                if (pid == selfPid || pid <= 4) continue;
                string p = ProcessUtil.PathOf(pid);
                if (p == null || Engine.InWindows(p)) continue;
                try { if (!Signature.IsTrusted(p) && !list.Contains(p)) list.Add(p); } catch (Exception) { }
                if (list.Count >= 5) break;
            }
            return string.Join(", ", list);
        }

        static string SafeHash(string path) { try { return Engine.HashFile(path); } catch (Exception) { return ""; } }

        // ---------- 2. Canh mục tự khởi động ----------
        static readonly string[] RunSubkeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        };
        static readonly string[] WinlogonSubkey = { @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon" };
        static readonly string[] WinlogonValues = { "Shell", "Userinit", "Taskman", "AppSetup" };
        static readonly string[] WindowsSubkey = { @"Software\Microsoft\Windows NT\CurrentVersion\Windows" };
        static readonly string[] WindowsValues = { "AppInit_DLLs", "LoadAppInit_DLLs" };
        const string IfeoSubkey = @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

        HashSet<string> Snapshot()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                string hive = root == Registry.CurrentUser ? "HKCU\\" : "HKLM\\";
                foreach (string sub in RunSubkeys)
                    try
                    {
                        using (var k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            foreach (string n in k.GetValueNames())
                                set.Add(hive + sub + "\\" + n + "=" + Convert.ToString(k.GetValue(n)));
                        }
                    }
                    catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
                AddFilteredValues(set, root, hive, WinlogonSubkey[0], WinlogonValues);
                AddFilteredValues(set, root, hive, WindowsSubkey[0], WindowsValues);
                try
                {
                    using (var k = root.OpenSubKey(IfeoSubkey))
                    {
                        if (k != null)
                            foreach (string sub in k.GetSubKeyNames())
                                using (var sk = k.OpenSubKey(sub))
                                {
                                    if (sk == null) continue;
                                    object dbg = sk.GetValue("Debugger");
                                    if (dbg != null && Convert.ToString(dbg) != "")
                                        set.Add(hive + IfeoSubkey + "\\" + sub + "=Debugger=" + Convert.ToString(dbg));
                                }
                    }
                }
                catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
            }
            foreach (var f in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
                try
                {
                    string dir = Environment.GetFolderPath(f);
                    if (Directory.Exists(dir)) foreach (string p in Directory.GetFiles(dir)) set.Add("STARTUP\\" + Path.GetFileName(p) + "=" + p);
                }
                catch (Exception ex) { if (!(ex is UnauthorizedAccessException || ex is IOException)) throw; }
            return set;
        }

        static void AddFilteredValues(HashSet<string> set, RegistryKey root, string hive, string sub, string[] names)
        {
            try
            {
                using (var k = root.OpenSubKey(sub))
                {
                    if (k == null) return;
                    foreach (string n in names)
                    {
                        object v = k.GetValue(n);
                        if (v != null) set.Add(hive + sub + "\\" + n + "=" + Convert.ToString(v));
                    }
                }
            }
            catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
        }

        void AutostartLoop()
        {
            while (!stop.WaitOne(2500))
            {
                HashSet<string> now;
                try { now = Snapshot(); } catch (Exception) { continue; }
                foreach (string entry in now)
                {
                    if (autostartSeen.Contains(entry) || !autostartHandled.Add(entry)) continue;
                    foreach (string file in ExtractPaths(entry))
                        if (File.Exists(Lp.X(file))) HandleAutostart(file);
                }
                autostartSeen = now;
            }
        }

        static IEnumerable<string> ExtractPaths(string entry)
        {
            int eq = entry.IndexOf('=');
            string val = eq >= 0 ? entry.Substring(eq + 1) : entry;
            val = Environment.ExpandEnvironmentVariables(val);
            if (entry.StartsWith("STARTUP\\")) { yield return val; yield break; }
            foreach (Match m in Regex.Matches(val, "\"([^\"]+)\"|([a-zA-Z]:\\\\[^\\s\",;]+?\\.\\w{2,4})(?=\\s|,|;|$)"))
            {
                string f = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                if (f.Length > 0) yield return f;
            }
        }

        void HandleAutostart(string file)
        {
            var scan = engine.ScanFile(file);
            if (scan.Level == Level.Malicious)
            {
                QItem item = null; string error = null;
                try { item = quarantine.Add(scan); }
                catch (IOException ex) { error = ex.Message; }
                catch (UnauthorizedAccessException ex) { error = ex.Message; }
                var h = Detected; if (h != null) h(new Finding { Result = scan, Item = item, Error = error });
                return;
            }
            // Chưa phải mã độc đã biết, nhưng vừa tự thêm vào khởi động: hỏi ý kiến (không tự cách ly nếu đã ký số).
            if (Signature.IsTrusted(file)) { var i = Info; if (i != null) i(L.T("Chương trình đã ký số tự thêm vào khởi động: ", "A signed program added itself to startup: ") + file); return; }
            var sus = new ScanResult { Path = file, Sha256 = scan.Sha256, Level = Level.Suspicious, Threat = "Behavior.TuKhoiDong",
                Detail = L.T("Chương trình này (chưa có chữ ký số) vừa tự thêm vào danh sách chạy cùng Windows.", "This program (unsigned) just added itself to run at Windows startup.") };
            var hh = Detected; if (hh != null) hh(new Finding { Result = sus, Item = null });
        }

        // ---------- 3. Canh lệnh phá hoại / tắt bảo vệ / tải-chạy mã độc ----------
        class Sig { public Regex Rx; public string Threat, Why; public bool High; }
        static readonly Sig[] CmdSigs =
        {
            // Xóa bản sao lưu / tắt khôi phục
            new Sig { Rx = new Regex(@"vssadmin(\.exe)?\b[^\r\n]{0,120}\bdelete\b[^\r\n]{0,30}\bshadows?\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "vssadmin delete shadows", High = true },
            new Sig { Rx = new Regex(@"wmic(\.exe)?\b[^\r\n]{0,120}\bshadowcopy\b[^\r\n]{0,30}\bdelete\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "wmic shadowcopy delete", High = true },
            new Sig { Rx = new Regex(@"wbadmin(\.exe)?\b[^\r\n]{0,60}\bdelete\b[^\r\n]{0,40}\b(catalog|systemstatebackup|backup)\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "wbadmin delete", High = true },
            new Sig { Rx = new Regex(@"bcdedit(\.exe)?\b[^\r\n]{0,120}(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", RegexOptions.IgnoreCase), Threat = "Behavior.TatKhoiPhuc", Why = "bcdedit disable recovery", High = true },
            new Sig { Rx = new Regex(@"reagentc(\.exe)?\b[^\r\n]{0,40}/disable\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatKhoiPhuc", Why = "reagentc /disable", High = true },
            // Tắt Defender / thêm loại trừ
            new Sig { Rx = new Regex(@"set-mppreference[^\r\n]{0,160}-disable\w+\s+(\$true|1)\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "Set-MpPreference disable", High = true },
            new Sig { Rx = new Regex(@"add-mppreference[^\r\n]{0,160}-exclusion(path|process|extension|ipaddress)\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "Add-MpPreference exclusion", High = true },
            new Sig { Rx = new Regex(@"reg(\.exe)?\s+add[^\r\n]{0,200}(disableantispyware|disableantivirus|disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection|disablescriptscanning)[^\r\n]{0,100}/d\s+1\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "registry disable Defender", High = true },
            new Sig { Rx = new Regex(@"(sc(\.exe)?\s+(stop|config)\b[^\r\n]{0,80}\b(windefend|wscsvc|securityhealthservice|msmpeng|sense)\b|net(\.exe)?\s+stop\s+(windefend|wscsvc|securityhealthservice|msmpeng|sense)\b)", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "stop security service", High = true },
            new Sig { Rx = new Regex(@"taskkill(\.exe)?[^\r\n]{0,100}/im\s+[""']?(msmpeng|windefend|securityhealthservice|justav)(\.exe)?\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "taskkill antivirus process", High = true },
            // Tắt tường lửa
            new Sig { Rx = new Regex(@"netsh(\.exe)?\s+(advfirewall|firewall)\b[^\r\n]{0,100}(state\s+off|opmode\s+disable)", RegexOptions.IgnoreCase), Threat = "Behavior.TatTuongLua", Why = "netsh firewall off", High = true },
            new Sig { Rx = new Regex(@"reg(\.exe)?\s+add[^\r\n]{0,160}enablefirewall[^\r\n]{0,80}/d\s+0\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatTuongLua", Why = "registry disable firewall", High = true },
            // Xóa nhật ký / dấu vết
            new Sig { Rx = new Regex(@"(wevtutil(\.exe)?\s+(cl|clear-log)\b|clear-eventlog\b|get-winevent[^\r\n]{0,80}-clearlog\b)", RegexOptions.IgnoreCase), Threat = "Behavior.XoaNhatKy", Why = "clear event log", High = true },
            new Sig { Rx = new Regex(@"cipher(\.exe)?\b[^\r\n]{0,30}/w:", RegexOptions.IgnoreCase), Threat = "Behavior.XoaDuLieu", Why = "cipher /w wipe free space", High = false },
            new Sig { Rx = new Regex(@"fsutil\b[^\r\n]{0,40}\busn\b[^\r\n]{0,30}deletejournal", RegexOptions.IgnoreCase), Threat = "Behavior.XoaNhatKy", Why = "fsutil usn deletejournal", High = false },
            // Tải và chạy không qua tệp / LOLBin
            new Sig { Rx = new Regex(@"mshta(\.exe)?\s+[""']?(https?://|javascript:|vbscript:)", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "mshta remote script", High = true },
            new Sig { Rx = new Regex(@"regsvr32(\.exe)?[^\r\n]{0,120}(/i:\s*https?://|scrobj\.dll)", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "regsvr32 scrobj scriptlet", High = true },
            new Sig { Rx = new Regex(@"rundll32(\.exe)?[^\r\n]{0,100}\bjavascript:", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "rundll32 javascript", High = true },
            new Sig { Rx = new Regex(@"powershell(\.exe)?[^\r\n]{0,160}(-w(indowstyle)?\s+hidden|exec(utionpolicy)?\s+bypass)[^\r\n]{0,160}(-enc|-encodedcommand|-e\s+[a-z0-9+/=]{20,})", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "hidden encoded PowerShell", High = true },
            new Sig { Rx = new Regex(@"powershell(\.exe)?[^\r\n]{0,200}(downloadstring|downloadfile|downloaddata|invoke-webrequest|net\.webclient|\biwr\b)[^\r\n]{0,200}(iex|invoke-expression|start-process)", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "PowerShell download and execute", High = false },
            new Sig { Rx = new Regex(@"powershell(\.exe)?[^\r\n]{0,200}(-enc|-encodedcommand|-e)\s+[a-z0-9+/=]{40,}", RegexOptions.IgnoreCase), Threat = "Behavior.LenhMaHoa", Why = "encoded PowerShell command", High = false },
            new Sig { Rx = new Regex(@"certutil(\.exe)?[^\r\n]{0,120}-urlcache[^\r\n]{0,80}https?://", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "certutil download", High = false },
            new Sig { Rx = new Regex(@"bitsadmin(\.exe)?[^\r\n]{0,100}/transfer\b", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "bitsadmin transfer", High = false },
            new Sig { Rx = new Regex(@"wmic(\.exe)?[^\r\n]{0,120}process\s+call\s+create\b", RegexOptions.IgnoreCase), Threat = "Behavior.TaiVaChay", Why = "wmic process call create", High = false },
            // Đánh cắp thông tin xác thực
            new Sig { Rx = new Regex(@"(procdump(\.exe)?[^\r\n]{0,120}lsass|comsvcs\.dll[^\r\n]{0,120}minidump|reg(\.exe)?\s+save[^\r\n]{0,120}(hklm\\(sam|security|system)\b|\\sam\b))", RegexOptions.IgnoreCase), Threat = "Behavior.DocMatKhau", Why = "dump credentials", High = true },
            // Tự khởi động / tạo tài khoản / tác vụ định kỳ
            new Sig { Rx = new Regex(@"reg(\.exe)?\s+add[^\r\n]{0,200}(currentversion\\run|currentversion\\runonce|winlogon|image file execution options|appinit_dlls)\b", RegexOptions.IgnoreCase), Threat = "Behavior.TuKhoiDong", Why = "registry autostart", High = false },
            new Sig { Rx = new Regex(@"schtasks(\.exe)?[^\r\n]{0,200}/create\b[^\r\n]{0,200}(powershell|cmd(\.exe)?|mshta|wscript|cscript|regsvr32|rundll32|https?://)", RegexOptions.IgnoreCase), Threat = "Behavior.TaoTacVu", Why = "schtasks create suspicious task", High = false },
            new Sig { Rx = new Regex(@"(net(\.exe)?\s+user\b[^\r\n]{0,120}/add\b|net(\.exe)?\s+localgroup\s+administrators\b[^\r\n]{0,120}/add\b)", RegexOptions.IgnoreCase), Threat = "Behavior.TaoTaiKhoan", Why = "create user/admin account", High = false }
        };

        /// <summary>Trả về (threat, lý do, mức cao) nếu dòng lệnh khớp hành vi phá hoại, ngược lại null. Thuần so khớp — kiểm thử được.</summary>
        public static string[] MatchDestructive(string cmdline)
        {
            if (string.IsNullOrEmpty(cmdline)) return null;
            foreach (var s in CmdSigs) if (s.Rx.IsMatch(cmdline)) return new[] { s.Threat, s.Why, s.High ? "1" : "0" };
            return null;
        }

        // Dò pid mới mỗi ~0,9s rồi đọc dòng lệnh của riêng pid đó (ổn định hơn, nhẹ khi rảnh, không cần quyền admin).
        // Pid chưa đọc được dòng lệnh (WMI chưa kịp, hoặc thiếu quyền) được thử lại vài nhịp rồi mới bỏ qua.
        void CommandLoop()
        {
            var tries = new Dictionary<int, int>();
            while (!stop.WaitOne(900))
            {
                int[] pids;
                try { pids = ProcessUtil.Pids(); } catch (Exception) { continue; }
                var live = new HashSet<int>(pids);
                var next = new HashSet<int>(cmdSeen.Where(p => live.Contains(p))); // giữ pid đã xét còn sống
                foreach (int pid in pids)
                {
                    if (pid == selfPid || pid <= 4 || cmdSeen.Contains(pid)) continue;
                    string cmd = null;
                    try { cmd = CommandLineOf(pid); } catch (Exception) { }
                    if (cmd == null)
                    {
                        int t; tries.TryGetValue(pid, out t);
                        if (t >= 3) next.Add(pid); else tries[pid] = t + 1; // thử lại tối đa 3 nhịp
                        continue;
                    }
                    tries.Remove(pid); next.Add(pid);
                    try { Inspect(pid, cmd); } catch (Exception) { }
                }
                foreach (int pid in tries.Keys.Where(p => !live.Contains(p)).ToArray()) tries.Remove(pid);
                cmdSeen = next;
            }
        }

        void Inspect(int pid, string cmd)
        {
            var hit = MatchDestructive(cmd);
            if (hit == null) return;
            string exe = ProcessUtil.PathOf(pid) ?? "";
            bool high = hit[2] == "1", killed = false;
            // Lệnh phá sao lưu/tắt bảo vệ gần như không bao giờ hợp lệ trên máy thường: chặn ngay nếu người dùng cho phép.
            if (high && QuarantineSuspicious) killed = ProcessUtil.Kill(pid);
            var a = Alarm; if (a != null) a(
                (killed ? L.T("Đã chặn hành vi phá hoại", "Blocked a destructive action") : L.T("Phát hiện hành vi đáng ngờ", "Detected a suspicious action")) + " – " + hit[0],
                L.T("Lệnh: ", "Command: ") + hit[1] + (exe != "" ? "  (" + exe + ")" : "")
                + L.T("\nDòng lệnh: ", "\nCommand line: ") + (cmd.Length > 240 ? cmd.Substring(0, 240) + "…" : cmd)
                + (killed ? L.T("\nĐã dừng tiến trình này.", "\nThis process was stopped.") : high ? L.T("\nKhông dừng được (có thể thiếu quyền); hãy kiểm tra ngay.", "\nCould not stop it (may lack permission); check immediately.") : L.T("\nKhông tự dừng để tránh tắt nhầm thao tác hợp lệ.", "\nNot stopped automatically to avoid interrupting a legitimate action.")));
        }

        static string CommandLineOf(int pid)
        {
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE ProcessId=" + pid))
                foreach (ManagementObject o in s.Get())
                    using (o) return Convert.ToString(o["CommandLine"]);
            }
            catch (Exception) { }
            return null;
        }

        public void Dispose()
        {
            stop.Set();
            lock (ransomWatch) { foreach (var w in ransomWatch.Values) w.Dispose(); ransomWatch.Clear(); }
        }
    }
}
