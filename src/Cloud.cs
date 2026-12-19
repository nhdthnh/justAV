using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading;

namespace JustAV
{
    /// <summary>Kết quả thô từ VirusTotal: mã HTTP + nội dung.</summary>
    public class CloudResp { public int Status; public string Body = ""; }

    /// <summary>
    /// Tra cứu VirusTotal theo SHA-256. CHỈ gửi mã hash, KHÔNG BAO GIỜ gửi tệp hay đường dẫn.
    /// Có giới hạn nhịp và bộ nhớ đệm trên đĩa để hợp hạn mức gói miễn phí (~4 lượt/phút, ~500/ngày).
    /// Tệp được kết luận là mã độc khi đủ số chương trình diệt virus báo độc, rồi đẩy sang luồng cách ly.
    /// </summary>
    public class Cloud : IDisposable
    {
        public const int MaliciousThreshold = 4; // số máy quét báo độc tối thiểu để kết luận
        const int MinGapMs = 16000, DailyCap = 450, MaxQueue = 500, CacheDays = 14;

        readonly Core core;
        readonly object gate = new object();
        readonly Dictionary<string, int> cache = new Dictionary<string, int>();
        readonly Dictionary<string, DateTime> cacheWhen = new Dictionary<string, DateTime>();
        readonly Queue<string[]> queue = new Queue<string[]>();   // mỗi mục: { đường dẫn, sha }
        readonly HashSet<string> queued = new HashSet<string>();
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        DateTime lastReq = DateTime.MinValue;
        string day = "";
        int dayCount;

        public volatile string Status = "";
        /// <summary>Gọi khi VirusTotal kết luận độc: (đường dẫn, sha, số máy quét báo độc).</summary>
        public Action<string, string, int> OnMalicious;
        /// <summary>Thay được trong kiểm thử: (sha, khóa) → kết quả HTTP.</summary>
        public Func<string, string, CloudResp> Fetch;

        public Cloud(Core c) { core = c; Fetch = Download; LoadCache(); }

        public bool Enabled { get { return core.VtKey != ""; } }

        public void Start() { new Thread(Loop) { IsBackground = true, Name = "cloud" }.Start(); }

        /// <summary>Đưa một tệp vào hàng đợi tra cứu (không chặn luồng quét). Nếu đã có trong đệm thì xử lý ngay.</summary>
        public void Check(string path, string sha)
        {
            if (!Enabled || string.IsNullOrEmpty(sha)) return;
            lock (gate)
            {
                int mal;
                if (Cached(sha, out mal)) { Act(path, sha, mal); return; }
                if (queued.Contains(sha) || queue.Count >= MaxQueue) return;
                queued.Add(sha);
                queue.Enqueue(new[] { path, sha });
            }
            wake.Set();
        }

        void Loop()
        {
            while (true)
            {
                if (stop.WaitOne(0)) return;
                string[] it = null;
                lock (gate) if (queue.Count > 0) { it = queue.Dequeue(); queued.Remove(it[1]); }
                if (it == null)
                {
                    if (WaitHandle.WaitAny(new WaitHandle[] { stop, wake }) == 0) return;
                    continue;
                }
                try { Lookup(it[0], it[1]); }
                catch (Exception ex)
                {
                    if (!(ex is WebException || ex is IOException || ex is FormatException)) throw; // luồng nền không được chết
                    Status = L.T("Lỗi tra cứu đám mây: ", "Cloud lookup error: ") + ex.Message;
                }
            }
        }

        void Lookup(string path, string sha)
        {
            string key = core.VtKey;
            if (key == "") return;
            int mal;
            if (Cached(sha, out mal)) { Act(path, sha, mal); return; }

            RollDay();
            if (dayCount >= DailyCap)
            {
                Status = L.T("Đã đạt hạn mức tra cứu VirusTotal trong ngày", "Daily VirusTotal lookup limit reached");
                Requeue(path, sha);
                stop.WaitOne(60000);
                return;
            }
            int gap = MinGapMs - (int)(DateTime.UtcNow - lastReq).TotalMilliseconds;
            if (gap > 0 && stop.WaitOne(gap)) return;
            lastReq = DateTime.UtcNow;

            CloudResp r = Fetch(sha, key);
            dayCount++;
            if (r.Status == 200)
            {
                mal = ParseMalicious(r.Body);
                Store(sha, mal);
                Status = L.T("Đã tra cứu VirusTotal lúc ", "VirusTotal checked at ") + DateTime.Now.ToString("HH:mm dd/MM");
                Act(path, sha, mal);
            }
            else if (r.Status == 404) Store(sha, 0); // VirusTotal chưa từng thấy tệp này: không kết luận là độc
            else if (r.Status == 401 || r.Status == 403)
            {
                Status = L.T("Khóa VirusTotal không hợp lệ hoặc bị từ chối", "VirusTotal key is invalid or was rejected");
                core.Log("VirusTotal", Status); // không bao giờ ghi khóa
                stop.WaitOne(300000);
            }
            else if (r.Status == 429)
            {
                Status = L.T("VirusTotal báo vượt hạn mức, sẽ thử lại", "VirusTotal rate limit hit; will retry");
                dayCount--; // lượt bị từ chối không tính
                Requeue(path, sha);
                stop.WaitOne(60000);
            }
        }

        void Requeue(string path, string sha)
        {
            lock (gate) if (!queued.Contains(sha) && queue.Count < MaxQueue) { queued.Add(sha); queue.Enqueue(new[] { path, sha }); }
        }

        void Act(string path, string sha, int mal)
        {
            if (mal < MaliciousThreshold) return;
            var h = OnMalicious; if (h != null) h(path, sha, mal);
        }

        /// <summary>Lấy số máy quét báo độc trong khối last_analysis_stats của phản hồi VirusTotal v3.</summary>
        public static int ParseMalicious(string json)
        {
            var m = Regex.Match(json ?? "", "\"last_analysis_stats\"\\s*:\\s*\\{[^{}]*?\"malicious\"\\s*:\\s*(\\d+)");
            return m.Success ? int.Parse(m.Groups[1].Value) : 0;
        }

        void RollDay()
        {
            string t = DateTime.UtcNow.ToString("yyyy-MM-dd");
            if (day != t) { day = t; dayCount = 0; }
        }

        // ---------- Bộ nhớ đệm trên đĩa ----------
        string CacheFile { get { return Path.Combine(core.DataDir, "vtcache.txt"); } }

        bool Cached(string sha, out int mal)
        {
            lock (gate)
            {
                DateTime w;
                if (cache.TryGetValue(sha, out mal) && cacheWhen.TryGetValue(sha, out w) && (DateTime.UtcNow - w).TotalDays < CacheDays) return true;
            }
            mal = 0; return false;
        }

        void Store(string sha, int mal)
        {
            lock (gate) { cache[sha] = mal; cacheWhen[sha] = DateTime.UtcNow; }
            try { File.AppendAllText(CacheFile, sha + "\t" + mal + "\t" + DateTime.UtcNow.ToString("o") + Environment.NewLine); }
            catch (IOException) { }
        }

        void LoadCache()
        {
            if (!File.Exists(CacheFile)) return;
            foreach (string l in File.ReadAllLines(CacheFile))
            {
                string[] p = l.Split('\t');
                DateTime w; int c;
                if (p.Length == 3 && int.TryParse(p[1], out c)
                    && DateTime.TryParse(p[2], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out w)
                    && (DateTime.UtcNow - w).TotalDays < CacheDays)
                { cache[p[0]] = c; cacheWhen[p[0]] = w; }
            }
        }

        static CloudResp Download(string sha, string key)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var q = (HttpWebRequest)WebRequest.Create("https://www.virustotal.com/api/v3/files/" + sha);
            q.UserAgent = "justAV/" + Program.Version;
            q.Headers["x-apikey"] = key;
            q.Accept = "application/json";
            q.Timeout = 30000; q.ReadWriteTimeout = 30000;
            q.AutomaticDecompression = DecompressionMethods.GZip;
            try
            {
                using (var r = (HttpWebResponse)q.GetResponse())
                using (var s = new StreamReader(r.GetResponseStream()))
                    return new CloudResp { Status = (int)r.StatusCode, Body = s.ReadToEnd() };
            }
            catch (WebException ex)
            {
                var hr = ex.Response as HttpWebResponse;
                if (hr == null) throw; // lỗi mạng thật
                using (hr)
                using (var s = new StreamReader(hr.GetResponseStream()))
                    return new CloudResp { Status = (int)hr.StatusCode, Body = s.ReadToEnd() };
            }
        }

        public void Dispose() { stop.Set(); wake.Set(); }
    }
}
