using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>
    /// Quét hệ thống ở mức người dùng: mục tự khởi động mở rộng, dịch vụ đáng ngờ, cấu hình khởi động
    /// (BootExecute / Winlogon) và tệp hosts bị sửa để chặn Windows Update / trang diệt virus / ngân hàng.
    /// Không phải rootkit scanner kernel; đây là lớp kiểm tra cấu hình và dấu hiệu rootkit phổ biến.
    /// </summary>
    public static class SystemScan
    {
        public class Entry { public string Location, Command; }

        static readonly string[] RunSubkeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        };
        const string Winlogon = @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
        const string WindowsKey = @"Software\Microsoft\Windows NT\CurrentVersion\Windows";
        const string Ifeo = @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        const string ServicesKey = @"SYSTEM\CurrentControlSet\Services";
        const string SessionManager = @"SYSTEM\CurrentControlSet\Control\Session Manager";

        static readonly string[] ProtectedDomains =
        {
            "microsoft.com", "windowsupdate.com", "windows.com", "msftconnecttest.com", "msftncsi.com",
            "windowsazure.com", "office.com", "office365.com", "live.com", "virustotal.com", "abuse.ch",
            "kaspersky", "bitdefender", "eset.com", "avast.com", "avg.com", "mcafee.com", "norton.com",
            "malwarebytes", "trendmicro", "sophos.com", "f-secure", "drweb", "360.cn", "avira",
            "paypal.com", "steampowered.com", "riotgames.com", "github.com", "dropbox.com", "icloud.com"
        };

        /// <summary>Mọi mục tự khởi động đáng chú ý (registry + thư mục Startup).</summary>
        public static List<Entry> Autostart()
        {
            var list = new List<Entry>();
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                string hive = root == Registry.CurrentUser ? "HKCU" : "HKLM";
                foreach (string sub in RunSubkeys)
                    try
                    {
                        using (var k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            foreach (string n in k.GetValueNames())
                            {
                                string v = Convert.ToString(k.GetValue(n));
                                if (!string.IsNullOrEmpty(v)) list.Add(new Entry { Location = hive + "\\" + sub + "\\" + n, Command = v });
                            }
                        }
                    }
                    catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
                AddValues(list, root, hive, Winlogon, new[] { "Shell", "Userinit", "Taskman", "AppSetup" });
                AddValues(list, root, hive, WindowsKey, new[] { "AppInit_DLLs", "LoadAppInit_DLLs" });
                try
                {
                    using (var k = root.OpenSubKey(Ifeo))
                        if (k != null)
                            foreach (string sub in k.GetSubKeyNames())
                                using (var sk = k.OpenSubKey(sub))
                                {
                                    if (sk == null) continue;
                                    string dbg = Convert.ToString(sk.GetValue("Debugger"));
                                    if (!string.IsNullOrEmpty(dbg)) list.Add(new Entry { Location = hive + "\\" + Ifeo + "\\" + sub + "\\Debugger", Command = dbg });
                                }
                }
                catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
            }
            foreach (var f in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
                try
                {
                    string dir = Environment.GetFolderPath(f);
                    if (!Directory.Exists(dir)) continue;
                    foreach (string p in Directory.GetFiles(dir))
                        list.Add(new Entry { Location = "STARTUP\\" + Path.GetFileName(p), Command = p });
                }
                catch (Exception ex) { if (!(ex is UnauthorizedAccessException || ex is IOException)) throw; }
            return list;
        }

        static void AddValues(List<Entry> list, RegistryKey root, string hive, string sub, string[] names)
        {
            try
            {
                using (var k = root.OpenSubKey(sub))
                {
                    if (k == null) return;
                    foreach (string n in names)
                    {
                        string v = Convert.ToString(k.GetValue(n));
                        if (!string.IsNullOrEmpty(v)) list.Add(new Entry { Location = hive + "\\" + sub + "\\" + n, Command = v });
                    }
                }
            }
            catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
        }

        /// <summary>Lấy các đường dẫn tệp có thể thực thi từ một dòng lệnh.</summary>
        public static IEnumerable<string> ExtractPaths(string command)
        {
            if (string.IsNullOrEmpty(command)) yield break;
            string val = Environment.ExpandEnvironmentVariables(command);
            foreach (Match m in Regex.Matches(val, "\"([^\"]+)\"|([a-zA-Z]:\\\\[^\\s\",;]+?\\.\\w{2,4})(?=\\s|,|;|$)"))
            {
                string f = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                if (f.Length > 0) yield return f;
            }
        }

        public static bool IsUserWritable(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string p = path.ToLowerInvariant();
            return p.Contains("\\appdata\\") || p.Contains("\\temp\\") || p.Contains("\\users\\public\\")
                || p.Contains("\\downloads\\") || p.Contains("\\desktop\\") || p.Contains("\\documents\\")
                || p.Contains("\\recycle") || p.Contains("\\$recycle.bin");
        }

        /// <summary>Dịch vụ chạy tệp từ thư mục người dùng ghi được, hoặc qua trình thông dịch script, là đáng ngờ.</summary>
        public static bool IsSuspiciousServicePath(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return false;
            string p = Environment.ExpandEnvironmentVariables(imagePath).Trim();
            string low = p.ToLowerInvariant();
            if (low.StartsWith("\\??\\")) low = low.Substring(4);
            string exe;
            if (p.StartsWith("\"")) { int q = p.IndexOf('"', 1); exe = q > 1 ? p.Substring(1, q - 1) : p.Trim('"'); }
            else { int sp = p.IndexOf(' '); exe = sp > 0 ? p.Substring(0, sp) : p; }
            string name = Path.GetFileName(exe.Trim('"')).ToLowerInvariant();
            // Chạy trực tiếp trình thông dịch script làm dịch vụ (có hoặc không có dấu ngoặc kép)
            switch (name)
            {
                case "cmd.exe": case "cmd":
                case "powershell.exe": case "powershell":
                case "pwsh.exe": case "pwsh":
                case "mshta.exe": case "mshta":
                case "rundll32.exe": case "regsvr32.exe":
                case "wscript.exe": case "cscript.exe":
                case "wmic.exe": case "bash.exe": case "wsl.exe":
                    return true;
            }
            // Dòng lệnh của dịch vụ chứa lệnh gọi trình thông dịch
            if (Regex.IsMatch(low, @"(^|[\s""/\\])(cmd(\.exe)?\s+/c|powershell(\.exe)?|pwsh(\.exe)?|mshta(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|wmic(\.exe)?|bash(\.exe)?|wsl(\.exe)?)(\s|$|"")"))
                return true;
            return IsUserWritable(exe);
        }

        /// <summary>Một dòng hosts đáng ngờ: chuyển tên miền bảo mật/cập nhật/diệt virus/ngân hàng sang localhost.</summary>
        public static bool IsSuspiciousHostsLine(string line, out string domain)
        {
            domain = "";
            if (string.IsNullOrEmpty(line)) return false;
            string l = line.Trim();
            if (l.Length == 0 || l[0] == '#') return false;
            int hash = l.IndexOf('#');
            if (hash >= 0) l = l.Substring(0, hash).Trim();
            string[] p = l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 2) return false;
            string ip = p[0];
            if (ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::1" && ip != "::") return false;
            string host = p[1].ToLowerInvariant().TrimEnd('.');
            domain = host;
            foreach (string d in ProtectedDomains)
                if (host == d || host.EndsWith("." + d)) return true;
            return false;
        }

        /// <summary>Quét mục tự khởi động, dịch vụ và cấu hình khởi động; trả về các phát hiện (mã độc hoặc nghi ngờ).</summary>
        public static List<ScanResult> Scan(Engine engine)
        {
            var found = new List<ScanResult>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var fileSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var e in Autostart())
            {
                // Chỉ kiểm tra tệp thực sự tồn tại và không nằm trong thư mục Windows/justAV.
                foreach (string f in ExtractPaths(e.Command))
                {
                    if (!File.Exists(Lp.X(f)) || Engine.InWindows(f) || engine.InDataDir(f)) continue;
                    if (!fileSeen.Add(f)) continue;
                    var r = engine.ScanFile(f);
                    if (r.Level == Level.Malicious || r.Level == Level.Suspicious)
                    {
                        if (r.Detail.Length == 0 || r.Detail.IndexOf(e.Location, StringComparison.OrdinalIgnoreCase) < 0)
                            r.Detail = (r.Detail.Length > 0 ? r.Detail + " - " : "") + L.T("Tự khởi động: ", "Autostart: ") + e.Location;
                        found.Add(r);
                    }
                }
            }

            // Dịch vụ
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(ServicesKey))
                {
                    if (k != null)
                        foreach (string name in k.GetSubKeyNames())
                        {
                            try
                            {
                                using (var sk = k.OpenSubKey(name))
                                {
                                    if (sk == null) continue;
                                    string image = Convert.ToString(sk.GetValue("ImagePath"));
                                    if (string.IsNullOrEmpty(image)) continue;
                                    if (IsSuspiciousServicePath(image))
                                    {
                                        string key = "SVC:" + name + ":" + image;
                                        if (seen.Add(key))
                                            found.Add(new ScanResult { Path = name, Level = Level.Suspicious, Threat = "System.DichVuDangNgo", NoFile = true,
                                                Detail = L.T("Dịch vụ chạy từ thư mục người dùng hoặc qua trình thông dịch: ", "Service runs from a user-writable folder or via a script interpreter: ") + image });
                                    }
                                    foreach (string f in ExtractPaths(image))
                                    {
                                        if (!File.Exists(Lp.X(f)) || Engine.InWindows(f)) continue;
                                        if (!fileSeen.Add(f)) continue;
                                        var r = engine.ScanFile(f);
                                        if (r.Level == Level.Malicious)
                                        {
                                            r.Detail = (r.Detail.Length > 0 ? r.Detail + " - " : "") + L.T("Dịch vụ: ", "Service: ") + name;
                                            found.Add(r);
                                        }
                                    }
                                }
                            }
                            catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }
                        }
                }
            }
            catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }

            // Cấu hình khởi động: BootExecute lạ
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(SessionManager))
                {
                    var be = k == null ? null : k.GetValue("BootExecute") as string[];
                    if (be != null)
                    {
                        string joined = string.Join(" | ", be).Trim();
                        string low = joined.ToLowerInvariant();
                        if (low.Length > 0 && low != "autocheck autochk *")
                        {
                            bool known = Regex.IsMatch(low, @"^(autocheck\s+autochk(\s+\*)?|autocheck\s+autochk\s+/p|.*windows.*|.*microsoft.*)$");
                            if (!known)
                                found.Add(new ScanResult { Path = "HKLM\\" + SessionManager + "\\BootExecute", Level = Level.Suspicious, Threat = "System.BootExecute", NoFile = true,
                                    Detail = L.T("BootExecute có chương trình chạy trước khi Windows khởi động: ", "BootExecute has a program that runs before Windows starts: ") + joined });
                        }
                    }
                }
            }
            catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }

            // Winlogon Shell / Userinit bị đổi
            foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
                try
                {
                    string hive = root == Registry.LocalMachine ? "HKLM" : "HKCU";
                    using (var k = root.OpenSubKey(Winlogon))
                    {
                        if (k == null) continue;
                        string shell = Convert.ToString(k.GetValue("Shell")).Trim();
                        string userinit = Convert.ToString(k.GetValue("Userinit")).Trim();
                        if (shell.Length > 0 && !shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                            found.Add(new ScanResult { Path = hive + "\\" + Winlogon + "\\Shell", Level = Level.Suspicious, Threat = "System.WinlogonBiSua", NoFile = true,
                                Detail = L.T("Winlogon Shell bị đổi thành: ", "Winlogon Shell was changed to: ") + shell });
                        string expectedUserinit = Path.Combine(Environment.SystemDirectory, "userinit.exe").ToLowerInvariant();
                        if (userinit.Length > 0 && !userinit.ToLowerInvariant().Trim().StartsWith(expectedUserinit, StringComparison.Ordinal))
                            found.Add(new ScanResult { Path = hive + "\\" + Winlogon + "\\Userinit", Level = Level.Suspicious, Threat = "System.WinlogonBiSua", NoFile = true,
                                Detail = L.T("Winlogon Userinit bị đổi thành: ", "Winlogon Userinit was changed to: ") + userinit });
                    }
                }
                catch (Exception ex) { if (!(ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException)) throw; }

            // Tệp hosts bị sửa để chặn trang bảo mật/ngân hàng
            CheckHosts(found);
            return found;
        }

        /// <summary>Kiểm tra hosts: chặn tên miền bảo mật/cập nhật/diệt virus/ngân hàng; bỏ qua đoạn do justAV chèn.</summary>
        public static void CheckHosts(List<ScanResult> found)
        {
            string hosts = WebGuard.HostsFile;
            string text;
            try { if (!File.Exists(hosts)) return; text = File.ReadAllText(hosts); }
            catch (Exception ex) { if (ex is IOException || ex is UnauthorizedAccessException) return; throw; }
            string clean = WebGuard.StripHosts(text);
            var suspicious = new List<string>();
            foreach (string line in clean.Split('\n'))
            {
                string domain;
                if (IsSuspiciousHostsLine(line, out domain) && !suspicious.Contains(domain)) suspicious.Add(domain);
            }
            if (suspicious.Count > 0)
                found.Add(new ScanResult { Path = hosts, Level = Level.Suspicious, Threat = "System.HostsBiSua", NoFile = true,
                    Detail = L.T("Tệp hosts đang chặn/chuyển hướng tên miền quan trọng: ", "The hosts file is blocking/redirecting important domains: ") + string.Join(", ", suspicious.Take(8).ToArray()) });
        }
    }
}
