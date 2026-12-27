using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace JustAV
{
    /// <summary>
    /// Chặn web độc hại / lừa đảo ở mức DNS bằng tệp hosts của Windows.
    /// Danh sách lấy từ URLhaus (hostfile công khai) hoặc tệp người dùng tự đặt, được chèn vào một đoạn
    /// có đánh dấu trong hosts để có thể gỡ sạch khi cần. justAV chạy không cần quyền quản trị nên việc
    /// ghi hosts được thực hiện bởi tiến trình phụ chạy với quyền quản trị ("justAV.exe /hosts ...").
    /// </summary>
    public static class WebGuard
    {
        public const string DefaultUrl = "https://urlhaus.abuse.ch/downloads/hostfile/";
        public const string StartMarker = "# justAV blocklist begin";
        public const string EndMarker = "# justAV blocklist end";
        const int MaxDomains = 30000;
        static readonly Regex DomainRx = new Regex(@"^[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?)+$", RegexOptions.Compiled);

        public static string HostsFile
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts"); }
        }

        public static string CacheFile(string dataDir) { return Path.Combine(dataDir, "webblock.txt"); }

        /// <summary>Tệp hosts hiện có chứa danh sách chặn do justAV quản lý không.</summary>
        public static bool IsApplied()
        {
            try { return File.Exists(HostsFile) && File.ReadAllText(HostsFile).IndexOf(StartMarker, StringComparison.OrdinalIgnoreCase) >= 0; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        /// <summary>Đọc danh sách tên miền từ nội dung kiểu hosts (0.0.0.0/127.0.0.1 tên-miền) hoặc mỗi dòng một tên miền.</summary>
        public static List<string> ParseHosts(string text)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<string>();
            if (string.IsNullOrEmpty(text)) return list;
            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash).Trim();
                string[] p = line.Split(new[] { ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                string host = p.Length == 0 ? "" : p.Length == 1 ? p[0] : (p[0] == "0.0.0.0" || p[0] == "127.0.0.1" || p[0] == "::1" ? p[1] : "");
                if (host == null) continue;
                host = host.ToLowerInvariant().TrimEnd('.');
                if (host.Length < 4 || host.Length > 253 || !host.Contains('.') || !DomainRx.IsMatch(host)) continue;
                if (host == "localhost" || host == "localhost.localdomain" || host == "broadcasthost" || host.EndsWith(".local")) continue;
                IPAddress ip;
                if (IPAddress.TryParse(host, out ip)) continue; // bỏ địa chỉ IP trần (ví dụ dòng chỉ có "0.0.0.0")
                if (seen.Add(host)) { list.Add(host); if (list.Count >= MaxDomains) break; }
            }
            return list;
        }

        /// <summary>Gỡ đoạn chặn do justAV chèn, giữ nguyên phần hosts còn lại.</summary>
        public static string StripHosts(string existing)
        {
            if (string.IsNullOrEmpty(existing)) return "";
            var sb = new StringBuilder();
            bool inside = false;
            foreach (string raw in existing.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string t = raw.Trim();
                if (t.Equals(StartMarker, StringComparison.OrdinalIgnoreCase)) { inside = true; continue; }
                if (t.Equals(EndMarker, StringComparison.OrdinalIgnoreCase)) { inside = false; continue; }
                if (inside) continue;
                sb.Append(raw).Append('\n');
            }
            return sb.ToString().TrimEnd('\n');
        }

        /// <summary>Ghép danh sách chặn vào hosts (thuần chuỗi, không ghi đĩa — kiểm thử được).</summary>
        public static string BuildHosts(string existing, IEnumerable<string> domains)
        {
            string clean = StripHosts(existing);
            var sb = new StringBuilder();
            if (clean.Length > 0) sb.Append(clean).Append('\n');
            sb.Append(StartMarker).Append('\n');
            sb.Append("# Managed by justAV - remove this block or use justAV to unblock\n");
            int n = 0;
            foreach (string d in domains)
            {
                if (n++ >= MaxDomains) break;
                sb.Append("0.0.0.0 ").Append(d).Append('\n');
            }
            sb.Append(EndMarker).Append('\n');
            return sb.ToString();
        }

        /// <summary>Tải danh sách từ mạng, chỉ giữ tên miền hợp lệ, lưu vào tệp đệm. Trả về số tên miền.</summary>
        public static int Download(string url, string cacheFile)
        {
            if (string.IsNullOrEmpty(url)) url = DefaultUrl;
            var uri = new Uri(url);
            if (uri.Scheme != "https" && uri.Scheme != "http") throw new InvalidDataException(L.T("Địa chỉ danh sách chặn không hợp lệ.", "Invalid blocklist address."));
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch (Exception) { }
            using (var wc = new WebClient())
            {
                wc.Encoding = Encoding.UTF8;
                wc.Headers[HttpRequestHeader.UserAgent] = "justAV/" + Program.Version;
                wc.Proxy = WebRequest.DefaultWebProxy;
                string text = wc.DownloadString(uri);
                var list = ParseHosts(text);
                if (list.Count == 0) throw new InvalidDataException(L.T("Danh sách chặn rỗng hoặc không đúng định dạng.", "The blocklist is empty or has an invalid format."));
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(cacheFile)));
                File.WriteAllLines(cacheFile, list, new UTF8Encoding(false));
                return list.Count;
            }
        }

        /// <summary>Áp danh sách đệm đã tải vào hosts (hỏi quyền quản trị).</summary>
        public static void ApplyElevated(string cacheFile)
        {
            if (!File.Exists(cacheFile)) throw new FileNotFoundException(L.T("Chưa có danh sách chặn. Hãy cập nhật danh sách trước.", "No blocklist yet. Update the list first."), cacheFile);
            RunElevated("/hosts \"" + cacheFile + "\"");
        }

        public static void ClearElevated() { RunElevated("/hosts clear"); }

        static void RunElevated(string arguments)
        {
            try
            {
                Process p;
                try
                {
                    p = Process.Start(new ProcessStartInfo(ApplicationExe, arguments) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                }
                catch (Win32Exception ex) { if (ex.NativeErrorCode == 1223) throw new FirewallAdmin.CancelledException(); throw; }
                using (p)
                {
                    if (!p.WaitForExit(120000)) throw new IOException(L.T("Cập nhật hosts không phản hồi.", "Updating hosts did not respond."));
                    if (p.ExitCode != 0) throw new IOException(L.T("Không ghi được tệp hosts (mã lỗi ", "Could not write the hosts file (error code ") + p.ExitCode + ").");
                }
            }
            catch (Win32Exception ex) { throw new IOException(ex.Message); }
        }

        static string ApplicationExe
        {
            get
            {
                string p = Process.GetCurrentProcess().MainModule.FileName;
                return p;
            }
        }

        /// <summary>Phía quản trị: "justAV.exe /hosts tệp" hoặc "/hosts clear".</summary>
        public static int Execute(string[] args)
        {
            try
            {
                if (args == null || args.Length == 0) return 2;
                bool clear = string.Equals(args[0], "clear", StringComparison.OrdinalIgnoreCase);
                string hosts = HostsFile;
                string existing = File.Exists(hosts) ? File.ReadAllText(hosts) : "";
                string output = clear ? StripHosts(existing) + (existing.Length > 0 ? "\n" : "") : BuildHosts(existing, File.ReadAllLines(args[0]));
                if (!clear) output = output.TrimEnd('\n') + "\n";
                else if (output.Trim().Length > 0) output = output.TrimEnd('\n') + "\n";
                else output = "";
                // Sao lưu một lần bản gốc để người dùng có thể khôi phục thủ công.
                string backup = hosts + ".justav.bak";
                if (!File.Exists(backup) && File.Exists(hosts)) { try { File.Copy(hosts, backup, false); } catch (IOException) { } }
                string dir = Path.GetDirectoryName(hosts);
                Directory.CreateDirectory(dir);
                var attr = File.Exists(hosts) ? File.GetAttributes(hosts) : FileAttributes.Normal;
                if ((attr & FileAttributes.ReadOnly) != 0) File.SetAttributes(hosts, attr & ~FileAttributes.ReadOnly);
                File.WriteAllText(hosts, output, new UTF8Encoding(false));
                return 0;
            }
            catch (Exception ex)
            {
                if (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException) return 1;
                throw;
            }
        }
    }

    /// <summary>Tự cập nhật danh sách chặn web mỗi 12 giờ nếu người dùng bật (chỉ tải về đệm; việc ghi hosts cần quyền quản trị).</summary>
    public class WebBlocklist : IDisposable
    {
        readonly Core core;
        Timer timer;
        public int LastCount { get; private set; }

        public WebBlocklist(Core core) { this.core = core; }

        public void Start()
        {
            if (timer != null) return;
            timer = new Timer(_ => { try { if (core.Get("webAuto", "0") == "1") Refresh(); } catch (Exception) { } }, null, 60000, 12 * 3600 * 1000);
        }

        /// <summary>Tải danh sách mới (không hỏi quyền). Trả về số tên miền; lỗi ném ra ngoài cho luồng gọi xử lý.</summary>
        public int Refresh()
        {
            string url = core.Get("webUrl", "");
            int n = WebGuard.Download(url, WebGuard.CacheFile(core.DataDir));
            LastCount = n;
            core.Set("webBlockUpdated", DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
            core.Log(L.T("Chặn web", "Web block"), L.T("Đã tải danh sách chặn: ", "Downloaded blocklist: ") + n.ToString("N0") + L.T(" tên miền", " domains"));
            return n;
        }

        public void Dispose() { if (timer != null) { timer.Dispose(); timer = null; } }
    }
}
