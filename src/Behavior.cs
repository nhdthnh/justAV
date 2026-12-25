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
    ///   1. Mồi nhử ransomware — rải tệp mồi ẩn; tiến trình nào sửa/xóa chúng bị coi là đang mã hóa tống tiền.
    ///   2. Canh mục tự khởi động — chương trình vừa tự thêm vào Run/RunOnce/Startup được quét và báo ngay.
    ///   3. Canh lệnh phá sao lưu — tiến trình chạy lệnh xóa shadow copy / tắt khôi phục / tắt Defender bị báo (và chặn).
    /// Giới hạn: không có driver kernel nên là phản ứng, và việc truy ra thủ phạm dựa vào Restart Manager + chữ ký số.
    /// </summary>
    public class Behavior : IDisposable
    {
        readonly Engine engine;
        readonly Quarantine quarantine;
        readonly List<string> folders;
        readonly bool watchCommands;
        readonly ManualResetEvent stop = new ManualResetEvent(false);

        readonly List<string> canaries = new List<string>();
        readonly Dictionary<string, FileSystemWatcher> canaryWatch = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        readonly object tripLock = new object();
        DateTime lastTrip = DateTime.MinValue;

        HashSet<string> autostartSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> autostartHandled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        HashSet<int> cmdSeen;
        readonly int selfPid = System.Diagnostics.Process.GetCurrentProcess().Id;

        public volatile bool QuarantineSuspicious = true;
        /// <summary>Phát hiện gắn với một tệp (thủ phạm mã hóa, chương trình tự khởi động): đi qua luồng cách ly/hỏi ý kiến.</summary>
        public event Action<Finding> Detected;
        /// <summary>Cảnh báo hành vi không gắn tệp cách ly được (lệnh phá sao lưu): (tiêu đề, chi tiết).</summary>
        public event Action<string, string> Alarm;
        public event Action<string> Info;

        public Behavior(Engine engine, Quarantine quarantine, List<string> folders) : this(engine, quarantine, folders, true) { }
        public Behavior(Engine engine, Quarantine quarantine, List<string> folders, bool watchCommands)
        { this.engine = engine; this.quarantine = quarantine; this.folders = folders; this.watchCommands = watchCommands; }

        public void Start()
        {
            PlaceCanaries();
            autostartSeen = Snapshot();
            new Thread(AutostartLoop) { IsBackground = true, Name = "autostart" }.Start();
            if (watchCommands)
            {
                cmdSeen = new HashSet<int>(ProcessUtil.Pids()); // không báo các tiến trình đã chạy từ trước
                new Thread(CommandLoop) { IsBackground = true, Name = "cmdwatch" }.Start();
            }
        }

        // ---------- 1. Mồi nhử ransomware ----------
        public static readonly string[] CanaryNames = { "~$0_justAV_backup.docx", "~$justAV_accounts.xlsx", "zzz_justAV_vault.pdf" };

        void PlaceCanaries()
        {
            byte[] body = System.Text.Encoding.ASCII.GetBytes("justAV ransomware canary. Do not edit or delete. Tep moi chong ma hoa tong tien cua justAV.");
            foreach (string folder in folders)
            {
                if (!Directory.Exists(folder)) continue;
                foreach (string name in CanaryNames)
                {
                    string path = Path.Combine(folder, name);
                    try
                    {
                        File.WriteAllBytes(Lp.X(path), body);
                        File.SetAttributes(Lp.X(path), FileAttributes.Hidden);
                        canaries.Add(path);
                    }
                    catch (Exception ex) { if (!(ex is IOException || ex is UnauthorizedAccessException)) throw; }
                }
                WatchCanaryFolder(folder);
            }
        }

        void WatchCanaryFolder(string folder)
        {
            try
            {
                var w = new FileSystemWatcher(folder) { IncludeSubdirectories = false, InternalBufferSize = 32768,
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size };
                FileSystemEventHandler onChange = (s, e) => { if (IsCanary(e.FullPath)) OnCanaryTouched(e.FullPath); };
                w.Changed += onChange;
                w.Deleted += onChange;
                w.Renamed += (s, e) => { if (IsCanary(e.OldFullPath) || IsCanary(e.FullPath)) OnCanaryTouched(e.OldFullPath); };
                w.EnableRaisingEvents = true;
                lock (canaryWatch) canaryWatch[folder] = w;
            }
            catch (Exception ex) { if (!(ex is IOException || ex is ArgumentException || ex is UnauthorizedAccessException)) throw; }
        }

        static bool IsCanary(string path) { return CanaryNames.Any(n => string.Equals(Path.GetFileName(path), n, StringComparison.OrdinalIgnoreCase)); }

        void OnCanaryTouched(string canaryPath)
        {
            lock (tripLock)
            {
                if ((DateTime.UtcNow - lastTrip).TotalSeconds < 8) return; // một đợt mã hóa chạm nhiều tệp: chỉ xử lý một lần
                lastTrip = DateTime.UtcNow;
            }
            ThreadPool.QueueUserWorkItem(_ => HandleTrip(canaryPath));
        }

        void HandleTrip(string canaryPath)
        {
            // Truy thủ phạm: tiến trình đang giữ (hoặc vừa giữ) tệp mồi, qua Restart Manager.
            string culprit = null;
            foreach (int pid in ProcessUtil.UsingFile(canaryPath))
            {
                if (pid == selfPid || pid <= 4) continue;
                string p = ProcessUtil.PathOf(pid);
                if (p == null || Engine.InWindows(p) || engine.InDataDir(p)) continue;
                culprit = p; break;
            }

            string detail = L.T("Một tiến trình vừa sửa/xóa tệp mồi chống mã hóa tống tiền: ", "A process just modified/deleted an anti-ransomware decoy file: ") + canaryPath;
            // Chỉ tự cách ly khi thủ phạm là tệp chưa ký số, ngoài thư mục Windows (tránh tắt nhầm chương trình hợp lệ).
            if (culprit != null && !Signature.IsTrusted(culprit))
            {
                var r = new ScanResult { Path = culprit, Sha256 = SafeHash(culprit), Level = Level.Malicious, Threat = "Behavior.MaHoaTongTien",
                    Detail = L.T("Nghi mã hóa tống tiền: chương trình này đang sửa hàng loạt tệp mồi. ", "Suspected ransomware: this program is modifying decoy files in bulk. ") + detail };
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
            Rearm();
        }

        void Rearm()
        {
            if (stop.WaitOne(1500)) return;
            byte[] body = System.Text.Encoding.ASCII.GetBytes("justAV ransomware canary. Do not edit or delete.");
            foreach (string path in canaries.ToArray())
                try { if (!File.Exists(Lp.X(path))) { File.WriteAllBytes(Lp.X(path), body); File.SetAttributes(Lp.X(path), FileAttributes.Hidden); } }
                catch (Exception ex) { if (!(ex is IOException || ex is UnauthorizedAccessException)) throw; }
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
        static readonly string[] RunSubkeys = { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" };

        HashSet<string> Snapshot()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
                foreach (string sub in RunSubkeys)
                    try
                    {
                        using (var k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            foreach (string n in k.GetValueNames())
                                set.Add((root == Registry.CurrentUser ? "HKCU\\" : "HKLM\\") + sub + "\\" + n + "=" + Convert.ToString(k.GetValue(n)));
                        }
                    }
                    catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
            foreach (var f in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
                try
                {
                    string dir = Environment.GetFolderPath(f);
                    if (Directory.Exists(dir)) foreach (string p in Directory.GetFiles(dir)) set.Add("STARTUP\\" + Path.GetFileName(p) + "=" + p);
                }
                catch (Exception ex) { if (!(ex is UnauthorizedAccessException || ex is IOException)) throw; }
            return set;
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
            foreach (Match m in Regex.Matches(val, "\"([^\"]+)\"|([a-zA-Z]:\\\\[^\\s\"]+?\\.\\w{2,4})(?=\\s|$)"))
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

        // ---------- 3. Canh lệnh phá sao lưu / tắt khôi phục / tắt Defender ----------
        class Sig { public Regex Rx; public string Threat, Why; public bool High; }
        static readonly Sig[] CmdSigs =
        {
            new Sig { Rx = new Regex(@"vssadmin(\.exe)?\b[^\r\n]{0,60}\bdelete\b[^\r\n]{0,20}\bshadows?\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "vssadmin delete shadows", High = true },
            new Sig { Rx = new Regex(@"wmic[^\r\n]{0,40}\bshadowcopy\b[^\r\n]{0,20}\bdelete\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "wmic shadowcopy delete", High = true },
            new Sig { Rx = new Regex(@"wbadmin\b[^\r\n]{0,40}\bdelete\b[^\r\n]{0,30}\b(catalog|systemstatebackup|backup)\b", RegexOptions.IgnoreCase), Threat = "Behavior.XoaSaoLuu", Why = "wbadmin delete", High = true },
            new Sig { Rx = new Regex(@"bcdedit\b[^\r\n]{0,80}(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", RegexOptions.IgnoreCase), Threat = "Behavior.TatKhoiPhuc", Why = "bcdedit disable recovery", High = true },
            new Sig { Rx = new Regex(@"\bcipher\b[^\r\n]{0,20}/w:", RegexOptions.IgnoreCase), Threat = "Behavior.XoaDuLieu", Why = "cipher /w wipe free space", High = false },
            new Sig { Rx = new Regex(@"fsutil\b[^\r\n]{0,30}\busn\b[^\r\n]{0,20}deletejournal", RegexOptions.IgnoreCase), Threat = "Behavior.XoaNhatKy", Why = "fsutil usn deletejournal", High = false },
            new Sig { Rx = new Regex(@"set-mppreference[^\r\n]{0,120}-disable\w+\s+(\$true|1)\b", RegexOptions.IgnoreCase), Threat = "Behavior.TatDefender", Why = "Set-MpPreference disable", High = true },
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
            // Lệnh phá sao lưu/tắt khôi phục gần như không bao giờ hợp lệ trên máy thường: chặn ngay nếu người dùng cho phép.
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
            lock (canaryWatch) { foreach (var w in canaryWatch.Values) w.Dispose(); canaryWatch.Clear(); }
            foreach (string path in canaries.ToArray())
                try { if (File.Exists(Lp.X(path))) { File.SetAttributes(Lp.X(path), FileAttributes.Normal); File.Delete(Lp.X(path)); } }
                catch (Exception) { }
        }
    }
}
