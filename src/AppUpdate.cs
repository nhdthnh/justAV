using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace JustAV
{
    /// <summary>Một bản phát hành trên GitHub Releases.</summary>
    public class AppRelease
    {
        public Version Version;
        public string Tag, Notes, PageUrl, ExeUrl, ExeSha256;
    }

    /// <summary>
    /// Kiểm tra và cài phiên bản mới của chính justAV từ GitHub Releases (repo <see cref="Repo"/>).
    /// Bản phát hành cần có tệp đính kèm tên <see cref="AssetName"/>. Tệp tải về được kiểm tra mã SHA-256
    /// (GitHub cung cấp sẵn), tên và phiên bản assembly, rồi chạy "justAV.exe /install /quiet" để thay bản đang chạy.
    /// </summary>
    public class AppUpdate : IDisposable
    {
        public const string Repo = "nhdthnh/justAV", AssetName = "justAV.exe";
        const long MaxExe = 64L * 1024 * 1024;
        static readonly TimeSpan Every = TimeSpan.FromHours(6);

        readonly Core core;
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        int busy;
        public volatile string Status = "Chưa kiểm tra phiên bản mới";
        public volatile AppRelease Pending;
        /// <summary>Có bản mới hơn bản đang chạy (gọi từ luồng nền).</summary>
        public event Action<AppRelease> Available;
        /// <summary>Thay được trong kiểm thử: url → nội dung JSON.</summary>
        public Func<string, string> GetJson = HttpGetString;

        public AppUpdate(Core c) { core = c; }

        public static Version Current { get { return Assembly.GetExecutingAssembly().GetName().Version; } }
        public bool AutoInstall { get { return core.Flag("autoUpdate"); } }
        string UpdateDir { get { return Path.Combine(core.DataDir, "update"); } }

        public void Start() { new Thread(Loop) { IsBackground = true, Name = "app-update" }.Start(); }
        public void Now() { wake.Set(); }

        void Loop()
        {
            if (stop.WaitOne(20000)) return; // để máy khởi động xong
            while (true)
            {
                DateTime last;
                DateTime.TryParse(core.Get("appUpdateLast", ""), null, System.Globalization.DateTimeStyles.RoundtripKind, out last);
                TimeSpan wait = last.Add(Every) - DateTime.UtcNow;
                if (wait <= TimeSpan.Zero || last > DateTime.UtcNow)
                {
                    try
                    {
                        var r = Check();
                        core.Set("appUpdateLast", DateTime.UtcNow.ToString("o"));
                        if (r != null && AutoInstall) Install(r);
                    }
                    catch (Exception ex) { Status = "Không kiểm tra được phiên bản mới: " + ex.Message; } // luồng nền không được chết
                    wait = Every;
                }
                int w = WaitHandle.WaitAny(new WaitHandle[] { stop, wake }, wait);
                if (w == 0) return;
                if (w == 1) core.Set("appUpdateLast", "");
            }
        }

        /// <summary>Hỏi GitHub bản mới nhất. Trả về bản phát hành nếu mới hơn bản đang chạy, ngược lại null.</summary>
        public AppRelease Check()
        {
            Status = "Đang kiểm tra phiên bản mới…";
            var r = Parse(GetJson("https://api.github.com/repos/" + Repo + "/releases/latest"));
            if (r.Version <= Normalize(Current))
            {
                Pending = null;
                Status = "Đang dùng bản mới nhất (" + Program.Version + "), kiểm tra lúc " + DateTime.Now.ToString("HH:mm dd/MM");
                return null;
            }
            if (r.ExeUrl == null) throw new InvalidDataException("Bản " + r.Tag + " không có tệp " + AssetName + ".");
            bool isNew = Pending == null || Pending.Version != r.Version;
            Pending = r;
            Status = "Có bản mới " + r.Version + " (đang dùng " + Program.Version + ")";
            if (isNew)
            {
                core.Log("Phiên bản mới", "GitHub có bản " + r.Tag + " – " + r.PageUrl);
                var h = Available; if (h != null) h(r);
            }
            return r;
        }

        public static AppRelease Parse(string json)
        {
            var o = (Dictionary<string, object>)new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }.DeserializeObject(json);
            var r = new AppRelease { Tag = Str(o, "tag_name"), Notes = Str(o, "body") ?? "", PageUrl = Str(o, "html_url") };
            Version v;
            if (r.Tag == null || !Version.TryParse(r.Tag.TrimStart('v', 'V'), out v)) throw new InvalidDataException("Tag phiên bản không hợp lệ: " + r.Tag);
            r.Version = Normalize(v);
            object assets;
            if (o.TryGetValue("assets", out assets) && assets is IEnumerable)
                foreach (object a in (IEnumerable)assets)
                {
                    var d = a as Dictionary<string, object>;
                    if (d == null || !string.Equals(Str(d, "name"), AssetName, StringComparison.OrdinalIgnoreCase)) continue;
                    r.ExeUrl = Str(d, "browser_download_url");
                    string digest = Str(d, "digest"); // "sha256:…", GitHub tự tính khi tải lên
                    if (digest != null && digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)) r.ExeSha256 = digest.Substring(7).ToLowerInvariant();
                }
            return r;
        }

        static string Str(Dictionary<string, object> o, string k) { object v; return o.TryGetValue(k, out v) && v != null ? v.ToString() : null; }
        static Version Normalize(Version v) { return new Version(v.Major, Math.Max(0, v.Minor), Math.Max(0, v.Build)); }

        /// <summary>Tải, kiểm tra rồi chạy bản mới để nó tự cài đè. Bản đang chạy sẽ được yêu cầu thoát.</summary>
        public void Install(AppRelease r)
        {
            if (Interlocked.Exchange(ref busy, 1) == 1) return;
            try
            {
                Directory.CreateDirectory(UpdateDir);
                string file = Path.Combine(UpdateDir, "justAV-" + r.Version + ".exe");
                Status = "Đang tải bản " + r.Version + "…";
                Download(r.ExeUrl, file);
                Verify(file, r);
                core.Log("Cập nhật ứng dụng", "Cài bản " + r.Version + " (thay " + Program.Version + ")");
                Status = "Đang cài bản " + r.Version + "…";
                Process.Start(new ProcessStartInfo(file, "/install /quiet") { UseShellExecute = false, WorkingDirectory = UpdateDir });
            }
            catch (Exception ex)
            {
                if (!(ex is WebException || ex is IOException || ex is InvalidDataException || ex is UnauthorizedAccessException
                    || ex is BadImageFormatException || ex is System.ComponentModel.Win32Exception)) throw;
                Status = "Không cập nhật được: " + ex.Message;
                core.Log("Cập nhật ứng dụng", Status);
                throw;
            }
            finally { busy = 0; }
        }

        static void Verify(string file, AppRelease r)
        {
            if (r.ExeSha256 != null)
            {
                string got;
                using (var h = SHA256.Create()) using (var f = File.OpenRead(file)) got = BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
                if (got != r.ExeSha256) { File.Delete(file); throw new InvalidDataException("Mã SHA-256 của tệp tải về không khớp với GitHub. Đã hủy cập nhật."); }
            }
            AssemblyName n;
            try { n = AssemblyName.GetAssemblyName(file); }
            catch (BadImageFormatException) { File.Delete(file); throw new InvalidDataException("Tệp tải về không phải chương trình justAV."); }
            if (n.Name != "justAV" || Normalize(n.Version) != r.Version)
            { File.Delete(file); throw new InvalidDataException("Tệp tải về là " + n.Name + " " + n.Version + ", không khớp bản " + r.Version + "."); }
        }

        static HttpWebRequest Request(string url)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var q = (HttpWebRequest)WebRequest.Create(url);
            q.UserAgent = "justAV/" + Program.Version;
            q.Timeout = 30000; q.ReadWriteTimeout = 60000;
            return q;
        }

        static void CheckHost(Uri u)
        {
            string h = u.Host.ToLowerInvariant();
            if (u.Scheme != "https" || !(h == "github.com" || h.EndsWith(".github.com") || h.EndsWith(".githubusercontent.com")))
                throw new InvalidDataException("Máy chủ tải về không phải GitHub: " + u.Host);
        }

        static string HttpGetString(string url)
        {
            var q = Request(url);
            q.Accept = "application/vnd.github+json";
            try
            {
                using (var r = q.GetResponse())
                {
                    CheckHost(r.ResponseUri);
                    using (var s = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) return s.ReadToEnd();
                }
            }
            catch (WebException ex)
            {
                var hr = ex.Response as HttpWebResponse;
                if (hr != null && hr.StatusCode == HttpStatusCode.NotFound) throw new InvalidDataException("Chưa có bản phát hành nào trên GitHub.");
                if (hr != null && (int)hr.StatusCode == 403) throw new InvalidDataException("GitHub tạm giới hạn số lượt hỏi, sẽ thử lại sau.");
                throw;
            }
        }

        static void Download(string url, string to)
        {
            CheckHost(new Uri(url));
            using (var r = Request(url).GetResponse())
            {
                CheckHost(r.ResponseUri);
                using (var i = r.GetResponseStream())
                using (var o = new FileStream(to, FileMode.Create, FileAccess.Write))
                {
                    var b = new byte[65536]; int n; long total = 0;
                    while ((n = i.Read(b, 0, b.Length)) > 0)
                    {
                        if ((total += n) > MaxExe) throw new InvalidDataException("Tệp tải về quá lớn.");
                        o.Write(b, 0, n);
                    }
                }
            }
        }

        /// <summary>Xóa bản cài đặt tải về từ lần cập nhật trước (gọi khi bản mới đã chạy).</summary>
        public void Cleanup()
        {
            if (!Directory.Exists(UpdateDir)) return;
            foreach (string f in Directory.GetFiles(UpdateDir))
                try { File.Delete(f); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }

        public void Dispose() { stop.Set(); }
    }
}
