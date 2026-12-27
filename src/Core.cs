using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace JustAV
{
    /// <summary>Phần chạy ngầm, không phụ thuộc cửa sổ nào.</summary>
    public class Core : IDisposable
    {
        public readonly string DataDir;
        public readonly Engine Engine;
        public readonly Quarantine Quarantine;
        public readonly Updater Updater;
        public readonly Cloud Cloud;
        public readonly AppUpdate AppUpdate;
        public readonly FirewallWatch Firewall;
        public readonly Scheduler Scheduler;
        public readonly WebBlocklist Web;
        public readonly Watchdog Watchdog;
        /// <summary>Phiên bản trước nếu lần chạy này là ngay sau khi cập nhật, ngược lại null.</summary>
        public readonly string UpdatedFrom;
        public Monitor Monitor;
        public Behavior Behavior;
        readonly Dictionary<string, string> settings = new Dictionary<string, string>();
        readonly object logLock = new object();

        public event Action<string> Logged;
        public event Action<Finding> Detected;
        /// <summary>Bảo vệ thời gian thực vừa bật/tắt (có thể gọi từ luồng nền).</summary>
        public event Action ProtectionChanged;
        /// <summary>Cảnh báo hành vi không gắn tệp cách ly được (tiêu đề, chi tiết) — để hiện thông báo khay.</summary>
        public event Action<string, string> BehaviorAlarm;

        public Core(string dataDir)
        {
            DataDir = dataDir;
            Directory.CreateDirectory(dataDir);
            // Kho hash đặt cạnh exe được dùng làm dữ liệu ban đầu (máy không có mạng, triển khai nhiều máy).
            foreach (string name in new[] { "hashes.db", "sources.txt" })
            {
                string seed = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, name), own = Path.Combine(dataDir, name);
                if (File.Exists(seed) && !File.Exists(own)) File.Copy(seed, own);
            }
            if (File.Exists(SettingsFile))
                foreach (string l in File.ReadAllLines(SettingsFile))
                { int i = l.IndexOf('='); if (i > 0) settings[l.Substring(0, i)] = l.Substring(i + 1); }
            TrimLog();
            Engine = new Engine(dataDir);
            Quarantine = new Quarantine(dataDir);
            Updater = new Updater(this);
            Cloud = new Cloud(this) { OnMalicious = OnCloudMalicious };
            Engine.CloudCheck = Cloud.Check;
            Cloud.Start();
            AppUpdate = new AppUpdate(this);
            Firewall = new FirewallWatch(this);
            Scheduler = new Scheduler(this, OnDetected);
            Web = new WebBlocklist(this);
            Watchdog = new Watchdog(this);
            string was = Get("version", "");
            if (was != Program.Version)
            {
                if (was != "") { UpdatedFrom = was; Log(L.T("Cập nhật ứng dụng", "App update"), L.T("Đã cập nhật từ ", "Updated from ") + was + L.T(" lên ", " to ") + Program.Version); }
                Set("version", Program.Version);
            }
            AppUpdate.Cleanup();
        }

        // ---------- Cài đặt ----------
        string SettingsFile { get { return Path.Combine(DataDir, "settings.txt"); } }
        public string Get(string k, string def) { lock (settings) { string v; return settings.TryGetValue(k, out v) ? v : def; } }
        public bool Flag(string k) { return Get(k, "1") != "0"; }
        public void Set(string k, string v)
        {
            lock (settings)
            {
                settings[k] = v;
                File.WriteAllLines(SettingsFile, settings.Select(x => x.Key + "=" + x.Value));
            }
        }
        public string Key
        {
            get
            {
                string v = Get("authKey", "");
                if (v == "") return "";
                try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser)); }
                catch (CryptographicException) { return ""; }
                catch (FormatException) { return ""; }
            }
            set { Set("authKey", value == "" ? "" : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser))); }
        }
        /// <summary>Khóa API VirusTotal, mã hóa theo tài khoản Windows như khóa cập nhật.</summary>
        public string VtKey
        {
            get
            {
                string v = Get("vtKey", "");
                if (v == "") return "";
                try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser)); }
                catch (CryptographicException) { return ""; }
                catch (FormatException) { return ""; }
            }
            set { Set("vtKey", value == "" ? "" : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser))); }
        }

        // ---------- Bảo vệ ----------
        readonly object protLock = new object();
        Timer resumeTimer;
        /// <summary>Thời điểm bảo vệ tự bật lại sau khi tạm tắt; null nếu không hẹn giờ.</summary>
        public DateTime? PausedUntil { get; private set; }

        public void SetRealtime(bool on)
        {
            lock (protLock)
            {
                if (resumeTimer != null) { resumeTimer.Dispose(); resumeTimer = null; }
                PausedUntil = null;
                if (Monitor != null) { Monitor.Dispose(); Monitor = null; }
                if (Behavior != null) { Behavior.Dispose(); Behavior = null; }
                if (on)
                {
                    var m = new Monitor(Engine, Quarantine) { QuarantineSuspicious = Flag("quarantineSuspicious") };
                    m.Info += s => Log(L.T("Thông tin", "Info"), s);
                    m.Detected += OnDetected;
                    m.Start();
                    Monitor = m;
                    if (Flag("behavior"))
                    {
                        var b = new Behavior(Engine, Quarantine, Targets.UserFolders()) { QuarantineSuspicious = Flag("quarantineSuspicious") };
                        b.Info += s => Log(L.T("Hành vi", "Behavior"), s);
                        b.Detected += OnDetected;
                        b.Alarm += (title, detail) =>
                        {
                            Log(L.T("Hành vi", "Behavior"), title + " – " + detail);
                            var ha = BehaviorAlarm; if (ha != null) ha(title, detail);
                        };
                        b.Start();
                        Behavior = b;
                    }
                }
            }
            Log(L.T("Bảo vệ", "Protection"), on ? L.T("Bật bảo vệ thời gian thực", "Real-time protection on") : L.T("Tắt bảo vệ thời gian thực", "Real-time protection off"));
            var h = ProtectionChanged; if (h != null) h();
        }

        /// <summary>Tạm tắt bảo vệ. minutes &gt; 0: tự bật lại sau từng ấy phút. untilResumed: giữ tắt cả sau khi khởi động lại,
        /// ngược lại lần chạy sau (khởi động lại máy) bảo vệ tự bật.</summary>
        public void Pause(int minutes, bool untilResumed)
        {
            Set("realtime", untilResumed ? "0" : "1");
            SetRealtime(false);
            if (minutes > 0)
                lock (protLock)
                {
                    PausedUntil = DateTime.Now.AddMinutes(minutes);
                    resumeTimer = new Timer(_ => { Log(L.T("Bảo vệ", "Protection"), L.T("Hết thời gian tạm tắt", "Pause time is over")); Resume(); }, null, minutes * 60000L, Timeout.Infinite);
                }
            Log(L.T("Bảo vệ", "Protection"), minutes > 0 ? L.T("Tạm tắt bảo vệ ", "Protection paused for ") + minutes + L.T(" phút", " minutes") : untilResumed ? L.T("Tắt bảo vệ đến khi bật lại", "Protection off until turned back on") : L.T("Tạm tắt bảo vệ đến khi khởi động lại", "Protection paused until restart"));
            var h = ProtectionChanged; if (h != null) h();
        }

        public void Resume() { Set("realtime", "1"); SetRealtime(true); }

        void OnDetected(Finding f)
        {
            Log(f.Item != null ? L.T("Đã cách ly", "Quarantined") : f.Result.Level == Level.Malicious ? L.T("Mã độc chưa cách ly", "Malware not quarantined") : L.T("Nghi ngờ", "Suspicious"),
                f.Result.Threat + " – " + f.Result.Path + " – " + f.Result.Detail + (f.Error == null ? "" : " – " + f.Error));
            var h = Detected; if (h != null) h(f);
        }

        /// <summary>VirusTotal kết luận một tệp lạ là mã độc: cách ly ngay rồi báo để người dùng quyết định.</summary>
        void OnCloudMalicious(string path, string sha, int mal)
        {
            var r = new ScanResult
            {
                Path = path, Sha256 = sha, Level = Level.Malicious, Threat = "VirusTotal." + mal,
                Detail = mal + L.T(" chương trình diệt virus trên VirusTotal xác định tệp này là mã độc", " antivirus engines on VirusTotal flag this file as malware")
            };
            QItem item = null; string error = null;
            try { item = Quarantine.Add(r); }
            catch (IOException ex) { error = ex.Message; }
            catch (UnauthorizedAccessException ex) { error = ex.Message; }
            if (error != null && !File.Exists(Lp.X(path))) return; // luồng khác đã xử lý xong
            OnDetected(new Finding { Result = r, Item = item, Error = error });
        }

        [DllImport("wscapi.dll")] static extern int WscGetSecurityProviderHealth(int provider, out int health);
        /// <summary>Windows có báo một antivirus chính đang hoạt động không. Windows Server không có dịch vụ này: coi như không.</summary>
        public static bool HasOtherAntivirus()
        {
            try { int h; return WscGetSecurityProviderHealth(4, out h) == 0 && h == 0; }
            catch (DllNotFoundException) { return false; }
            catch (EntryPointNotFoundException) { return false; }
        }

        // ---------- Bộ nhớ ----------
        [DllImport("psapi.dll")] static extern bool EmptyWorkingSet(IntPtr h);
        public static void TrimMemory()
        {
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
            using (var p = Process.GetCurrentProcess()) EmptyWorkingSet(p.Handle);
        }

        // ---------- Nhật ký ----------
        public string LogFile { get { return Path.Combine(DataDir, "log.txt"); } }
        public void Log(string what, string detail)
        {
            string line = DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss") + "\t" + what + "\t" + detail.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
            lock (logLock) try { File.AppendAllText(LogFile, line + Environment.NewLine); } catch (IOException) { }
            var h = Logged; if (h != null) h(line);
        }
        void TrimLog()
        {
            if (!File.Exists(LogFile) || new FileInfo(LogFile).Length < 1000000) return;
            var all = File.ReadAllLines(LogFile);
            File.WriteAllLines(LogFile, all.Skip(Math.Max(0, all.Length - 1000)));
        }

        public void Dispose()
        {
            Updater.Dispose();
            AppUpdate.Dispose();
            Firewall.Dispose();
            Scheduler.Dispose();
            Web.Dispose();
            Watchdog.Dispose();
            Cloud.Dispose();
            lock (protLock) { if (resumeTimer != null) resumeTimer.Dispose(); }
            if (Monitor != null) Monitor.Dispose();
            if (Behavior != null) Behavior.Dispose();
        }
    }

    /// <summary>Tải danh sách hash mã độc mới theo lịch. Chỉ tải danh sách, không tải mẫu mã độc.</summary>
    public class Updater : IDisposable
    {
        public class Source { public double Hours; public string Url; public string Name { get { return new Uri(Url.Replace("{KEY}", "KEY")).Host; } } }
        const long MaxDownload = 400L * 1024 * 1024;

        readonly Core core;
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        readonly Dictionary<string, DateTime> nextTry = new Dictionary<string, DateTime>();
        bool force;
        volatile string status;
        /// <summary>Chưa có trạng thái thì hiện câu mặc định theo ngôn ngữ đang chọn.</summary>
        public string Status { get { return status ?? L.T("Chưa cập nhật", "Not updated yet"); } set { status = value; } }
        /// <summary>Thay được trong kiểm thử: (url, tệp đích).</summary>
        public Action<string, string> Fetch = Download;

        public Updater(Core c) { core = c; }

        public void Start() { new Thread(Loop) { IsBackground = true, Name = "update" }.Start(); }
        public void Now() { force = true; wake.Set(); }

        public List<Source> Sources()
        {
            var l = new List<Source>
            {
                new Source { Hours = 1, Url = "https://mb-api.abuse.ch/v2/files/exports/{KEY}/recent.csv" },
                new Source { Hours = 24, Url = "https://malshare.com/daily/malshare.current.sha256.txt" }
            };
            string f = Path.Combine(core.DataDir, "sources.txt");
            if (File.Exists(f))
                foreach (string raw in File.ReadAllLines(f))
                {
                    string[] p = raw.Trim().Split(new[] { ' ', '\t' }, 2, StringSplitOptions.RemoveEmptyEntries);
                    double h; Uri u;
                    if (p.Length == 2 && double.TryParse(p[0], NumberStyles.Float, CultureInfo.InvariantCulture, out h)
                        && Uri.TryCreate(p[1].Replace("{KEY}", "KEY"), UriKind.Absolute, out u) && u.Scheme == "https")
                        l.Add(new Source { Hours = Math.Max(1, h), Url = p[1] });
                }
            return l;
        }

        void Loop()
        {
            if (stop.WaitOne(5000)) return;
            while (true)
            {
                bool f = force; force = false;
                try { RunOnce(f); }
                catch (Exception ex) { Status = L.T("Lỗi cập nhật: ", "Update error: ") + ex.Message; core.Log(L.T("Cập nhật", "Update"), Status); } // luồng nền không được chết
                if (WaitHandle.WaitAny(new WaitHandle[] { stop, wake }, 5 * 60 * 1000) == 0) return;
            }
        }

        public void RunOnce(bool all)
        {
            string key = core.Key; bool did = false;
            foreach (var s in Sources())
            {
                if (stop.WaitOne(0)) return;
                if (s.Url.Contains("{KEY}") && key == "") continue;
                DateTime last, retry;
                DateTime.TryParse(core.Get("last:" + Id(s), ""), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out last);
                if (!all && DateTime.UtcNow < last.AddHours(s.Hours) && last <= DateTime.UtcNow) continue;
                if (!all && nextTry.TryGetValue(s.Url, out retry) && DateTime.UtcNow < retry) continue;
                string tmp = Path.Combine(core.DataDir, "download.tmp");
                Status = L.T("Đang cập nhật từ ", "Updating from ") + s.Name + "…";
                did = true;
                try
                {
                    Fetch(s.Url.Replace("{KEY}", Uri.EscapeDataString(key)), tmp);
                    long n = core.Engine.Db.Import(tmp);
                    core.Set("last:" + Id(s), DateTime.UtcNow.ToString("o"));
                    Status = L.T("Cập nhật lúc ", "Updated at ") + DateTime.Now.ToString("HH:mm dd/MM");
                    core.Log(L.T("Cập nhật", "Update"), s.Name + L.T(": thêm ", ": added ") + n.ToString("N0") + L.T(" mẫu mới", " new samples"));
                }
                catch (Exception ex)
                {
                    if (!(ex is WebException || ex is IOException || ex is InvalidDataException || ex is UnauthorizedAccessException)) throw;
                    var we = ex as WebException; var hr = we == null ? null : we.Response as HttpWebResponse;
                    string why = hr != null && (int)hr.StatusCode == 401 ? L.T("khóa cập nhật không hợp lệ", "invalid update key") : ex.Message;
                    nextTry[s.Url] = DateTime.UtcNow.AddMinutes(30);
                    Status = L.T("Không cập nhật được từ ", "Could not update from ") + s.Name + ": " + why;
                    core.Log(L.T("Cập nhật", "Update"), Status); // không bao giờ ghi URL vì có chứa khóa
                }
                finally { File.Delete(tmp); }
            }
            if (did) Core.TrimMemory();
        }

        static string Id(Source s)
        {
            using (var h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(s.Url)), 0, 6).Replace("-", "");
        }

        static void Download(string url, string to)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var q = (HttpWebRequest)WebRequest.Create(url);
            q.UserAgent = "justAV/" + Program.Version;
            q.Timeout = 60000; q.ReadWriteTimeout = 60000;
            q.AutomaticDecompression = DecompressionMethods.GZip;
            using (var r = q.GetResponse())
            {
                if (r.ResponseUri.Scheme != "https") throw new InvalidDataException(L.T("Máy chủ chuyển hướng sang kết nối không an toàn.", "The server redirected to an insecure connection."));
                using (var i = r.GetResponseStream())
                using (var o = new FileStream(to, FileMode.Create, FileAccess.Write))
                {
                    var b = new byte[65536]; int n; long total = 0;
                    while ((n = i.Read(b, 0, b.Length)) > 0)
                    {
                        if ((total += n) > MaxDownload) throw new InvalidDataException(L.T("Dữ liệu tải về quá lớn.", "The download is too large."));
                        o.Write(b, 0, n);
                    }
                }
            }
        }

        public void Dispose() { stop.Set(); }
    }
}
