using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace JustAV
{
    public enum Level { Clean, Suspicious, Malicious, Skipped, Error }

    public class ScanResult
    {
        public string Path, Threat = "", Detail = "", Sha256 = "";
        public Level Level = Level.Clean;
        public bool Partial; // tệp quá lớn / nén có mật khẩu: không đọc được toàn bộ nội dung
        public bool NoFile; // phát hiện không gắn với một tệp (bộ nhớ, registry, hosts): không thể cách ly như tệp
    }

    /// <summary>Hash → chữ ký → AMSI (Defender) → giải nén ZIP → heuristic.</summary>
    public class Engine : IDisposable
    {
        public const int MaxBuffer = 16 * 1024 * 1024;
        const int MaxEntry = 8 * 1024 * 1024, MaxZipEntries = 2000;
        const long MaxZipTotal = 256L * 1024 * 1024;
        const int SuspiciousScore = 50;
        const int ErrVirusInfected = unchecked((int)0x800700E1), ErrVirusDeleted = unchecked((int)0x800700E2);

        // Ghép lúc chạy để chính ứng dụng không chứa chuỗi thử nghiệm.
        public static readonly string TestMarker = string.Join("-", new[] { "LACHAN", "ANTIVIRUS", "TEST", "FILE" });

        static readonly HashSet<string> ExecExt = Set(".exe .scr .com .pif .cpl .dll .sys .msi");
        static readonly HashSet<string> ScriptExt = Set(".ps1 .psm1 .psd1 .ps1xml .bat .cmd .vbs .vbe .js .jse .wsf .wsh .hta .reg .inf .sct");
        static readonly HashSet<string> LureExt = Set(".pdf .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .pptm .txt .rtf .jpg .jpeg .png .gif .mp3 .mp4 .zip .rar .csv .html .lnk .url .chm");
        static readonly HashSet<string> ContainerExt = Set(".zip .rar .7z .iso .img .jar .tar .cab .lnk .docm .xlsm .pptm .doc .xls .one");
        static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

        class Rule { public string Kind, Name; public int Score; public Regex[] Rx; public byte[][][] Bytes; }

        readonly List<Rule> rules = new List<Rule>();
        readonly object hashLock = new object();
        public readonly HashDb Db;
        readonly HashSet<string> allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly byte[][] marker;
        readonly string dataDir;
        IntPtr amsi = IntPtr.Zero;

        public Engine(string dataDir)
        {
            this.dataDir = System.IO.Path.GetFullPath(dataDir).TrimEnd('\\');
            Directory.CreateDirectory(this.dataDir);
            marker = Encode(TestMarker);
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("rules.txt"))
            using (var r = new StreamReader(s)) LoadRules(r.ReadToEnd());
            Db = new HashDb(System.IO.Path.Combine(dataDir, "hashes.db"));
            string v1 = System.IO.Path.Combine(dataDir, "hashes.txt"); // kho của phiên bản 1
            if (File.Exists(v1)) { Db.Import(v1); File.Delete(v1); }
            ReadHashes(System.IO.Path.Combine(dataDir, "allow.txt"), allowed);
            try { allowed.Add(HashFile(Assembly.GetExecutingAssembly().Location)); } catch (IOException) { }
            try { if (AmsiInitialize("justAV", out amsi) != 0) amsi = IntPtr.Zero; }
            catch (DllNotFoundException) { }
        }

        public bool AmsiReady { get { return amsi != IntPtr.Zero; } }
        public long HashCount { get { return Db.Count; } }
        public int RuleCount { get { return rules.Count; } }

        /// <summary>Được Core gắn: đẩy tệp lạ chưa ký lên tra cứu đám mây (đường dẫn, sha). Không chặn luồng quét.</summary>
        public Action<string, string> CloudCheck;

        static HashSet<string> Set(string s) { return new HashSet<string>(s.Split(' '), StringComparer.OrdinalIgnoreCase); }
        static byte[][] Encode(string s) { return new[] { Encoding.ASCII.GetBytes(s), Encoding.Unicode.GetBytes(s) }; }

        public static bool IsRisky(string path)
        {
            string e = Ext(path);
            return ExecExt.Contains(e) || ScriptExt.Contains(e) || ContainerExt.Contains(e);
        }
        public static bool InWindows(string path) { return path.StartsWith(WinDir, StringComparison.OrdinalIgnoreCase); }
        public bool InDataDir(string path) { return path.StartsWith(dataDir + "\\", StringComparison.OrdinalIgnoreCase); }

        static string Ext(string name)
        {
            int slash = name.LastIndexOfAny(new[] { '\\', '/' }), dot = name.LastIndexOf('.');
            return dot > slash ? name.Substring(dot).TrimEnd() : "";
        }

        void LoadRules(string text)
        {
            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                string[] p = line.Split(new[] { '|' }, 4);
                string[] pats = p[3].Split(new[] { "&&" }, StringSplitOptions.None);
                var r = new Rule { Kind = p[0], Score = int.Parse(p[1]), Name = p[2] };
                if (r.Kind == "SCRIPT" || r.Kind == "MACRO")
                    r.Rx = pats.Select(x => new Regex(x, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))).ToArray();
                else r.Bytes = pats.Select(x => Encode(x.StartsWith("b64:") ? Encoding.ASCII.GetString(Convert.FromBase64String(x.Substring(4))) : x)).ToArray();
                rules.Add(r);
            }
        }

        // ---------- Danh sách hash ----------
        static void ReadHashes(string file, HashSet<string> into)
        {
            if (!File.Exists(file)) return;
            foreach (string line in File.ReadLines(file))
                foreach (Match m in Regex.Matches(line, @"\b[0-9a-fA-F]{64}\b"))
                    into.Add(m.Value.ToLowerInvariant());
        }

        public void Allow(string sha)
        {
            lock (hashLock)
                if (allowed.Add(sha)) File.AppendAllLines(System.IO.Path.Combine(dataDir, "allow.txt"), new[] { sha });
        }

        public static string HashFile(string path)
        {
            using (var f = Open(path)) using (var h = SHA256.Create()) return Hex(h.ComputeHash(f));
        }
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
        static FileStream Open(string p) { return new FileStream(Lp.X(p), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan); }

        // ---------- Quét ----------
        public ScanResult ScanFile(string path)
        {
            var res = new ScanResult { Path = path };
            try
            {
                var fi = new FileInfo(Lp.X(path));
                // Tệp chỉ có trên đám mây (OneDrive...): đọc sẽ kích hoạt tải về.
                if (fi.Exists && ((int)fi.Attributes & (0x1000 | 0x400000)) != 0) { res.Level = Level.Skipped; return res; }
                using (var f = Open(path))
                {
                    var d = Digest.Read(f, MaxBuffer, long.MaxValue);
                    res.Sha256 = Hex(d.Sha);
                    res.Partial = d.Length > MaxBuffer;
                    lock (hashLock) if (allowed.Contains(res.Sha256)) return res;
                    if (Known(d)) return Bad(res, "Hash.MaDocDaBiet", L.T("Trùng mã nhận dạng của mẫu mã độc đã biết", "Matches the fingerprint of known malware"));
                    long budget = MaxZipTotal;
                    f.Position = 0;
                    Inspect(path, d.Head, res, 0, ref budget, f);
                    MaybeCloud(path, res, d.Head);
                }
            }
            catch (Exception ex)
            {
                if (ex.HResult == ErrVirusInfected || ex.HResult == ErrVirusDeleted)
                    return Bad(res, "Defender.DaChan", L.T("Microsoft Defender đã chặn truy cập tệp này", "Microsoft Defender blocked access to this file"));
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException
                      || ex is NotSupportedException || ex is ArgumentException)) throw;
                res.Level = Level.Error;
                res.Detail = ex.Message;
            }
            return res;
        }

        public ScanResult ScanBytes(string name, byte[] data)
        {
            var res = new ScanResult { Path = name };
            long budget = MaxZipTotal;
            Inspect(name, data, res, 0, ref budget, new MemoryStream(data));
            return res;
        }

        // Tệp lạ, có thể chạy, chưa ký số đáng tin → nhờ VirusTotal xác nhận. Chỉ gửi mã hash.
        void MaybeCloud(string path, ScanResult res, byte[] head)
        {
            var h = CloudCheck;
            if (h == null || res.Sha256 == "") return;
            if (res.Level != Level.Clean && res.Level != Level.Suspicious) return; // đã bắt được tại máy thì khỏi hỏi
            if (InWindows(path) || InDataDir(path)) return;
            if (!(IsPe(head) || ScriptExt.Contains(Ext(path)))) return;
            lock (hashLock) if (allowed.Contains(res.Sha256)) return;
            if (res.Level == Level.Clean && Signature.IsTrusted(path)) return; // đã ký số đáng tin thì không cần đám mây
            h(path, res.Sha256);
        }

        static ScanResult Bad(ScanResult r, string threat, string detail)
        {
            r.Level = Level.Malicious; r.Threat = threat; r.Detail = detail;
            return r;
        }

        /// <summary>Đọc tuần tự: băm toàn bộ nhưng chỉ giữ phần đầu trong RAM.</summary>
        class Digest
        {
            public byte[] Head, Sha, Md5; public long Length;
            public static Digest Read(Stream s, int keep, long limit)
            {
                var d = new Digest();
                using (var sha = SHA256.Create())
                using (var md5 = MD5.Create())
                using (var ms = s.CanSeek ? new MemoryStream((int)Math.Min(s.Length, keep)) : new MemoryStream())
                {
                    var b = new byte[65536]; int n;
                    while (d.Length < limit && (n = s.Read(b, 0, (int)Math.Min(b.Length, limit - d.Length))) > 0)
                    {
                        sha.TransformBlock(b, 0, n, null, 0); md5.TransformBlock(b, 0, n, null, 0);
                        if (ms.Length < keep) ms.Write(b, 0, (int)Math.Min(n, keep - ms.Length));
                        d.Length += n;
                    }
                    sha.TransformFinalBlock(b, 0, 0); md5.TransformFinalBlock(b, 0, 0);
                    d.Sha = sha.Hash; d.Md5 = md5.Hash;
                    d.Head = ms.Capacity == ms.Length ? ms.GetBuffer() : ms.ToArray();
                }
                return d;
            }
        }
        // Tệp rỗng có thể lẫn trong danh sách hash công khai: không bao giờ coi là mã độc.
        bool Known(Digest d) { return d.Length > 0 && (Db.Contains(d.Sha) || Db.Contains(d.Md5)); }
        void Inspect(string name, byte[] data, ScanResult res, int depth, ref long budget, Stream whole)
        {
            if (data.Length == 0) return;
            string where = depth == 0 ? "" : L.T(" (trong tệp nén: ", " (inside archive: ") + name + ")";
            if (Has(data, marker)) { Bad(res, "JustAV.TepThuNghiem", L.T("Tệp thử nghiệm vô hại", "Harmless test file") + where); return; }
            if (amsi != IntPtr.Zero)
            {
                int verdict;
                if (AmsiScanBuffer(amsi, data, (uint)data.Length, name, IntPtr.Zero, out verdict) == 0 && verdict >= 32768)
                { Bad(res, "Defender.PhatHien", L.T("Bộ máy Microsoft Defender (AMSI) xác định là mã độc", "Microsoft Defender engine (AMSI) identifies it as malware") + where); return; }
            }
            Heuristics(name, data, res, depth, where);
            if (data.Length > 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4)
            {
                if (depth >= 3) res.Partial = true; else Unzip(whole, res, depth, ref budget);
            }
            else if (depth == 0 && IsExternalArchive(data)) ExtractWithTar(name, res, depth, ref budget);
        }

        static bool IsExternalArchive(byte[] d)
        {
            if (d.Length >= 6 && d[0] == 0x37 && d[1] == 0x7A && d[2] == 0xBC && d[3] == 0xAF && d[4] == 0x27 && d[5] == 0x1C) return true; // 7z
            if (d.Length >= 7 && d[0] == 'R' && d[1] == 'a' && d[2] == 'r' && d[3] == '!' && d[4] == 0x1A && d[5] == 0x07) return true; // RAR
            if (d.Length >= 0x8006 && d[0x8001] == 'C' && d[0x8002] == 'D' && d[0x8003] == '0' && d[0x8004] == '0' && d[0x8005] == '1') return true; // ISO
            if (d.Length >= 262 && d[257] == 'u' && d[258] == 's' && d[259] == 't' && d[260] == 'a' && d[261] == 'r') return true; // TAR
            if (d.Length >= 4 && d[0] == 'M' && d[1] == 'S' && d[2] == 'C' && d[3] == 'F') return true; // CAB
            return false;
        }

        // Giải nén 7z/RAR/ISO/TAR/CAB bằng tar.exe có sẵn của Windows 10/11 (libarchive), giới hạn dung lượng/thời gian.
        void ExtractWithTar(string path, ScanResult res, int depth, ref long budget)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(Lp.X(path)) || budget <= 0) return;
            string temp = Path.Combine(Path.GetTempPath(), "justAV-ar-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(temp);
                var psi = new ProcessStartInfo("tar.exe", "-xf \"" + path + "\" -C \"" + temp + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using (var p = Process.Start(psi))
                {
                    p.BeginOutputReadLine(); p.BeginErrorReadLine();
                    if (!p.WaitForExit(20000)) { try { p.Kill(); } catch (Exception) { } res.Partial = true; return; }
                    if (p.ExitCode != 0) { res.Partial = true; if (p.ExitCode != 1) return; }
                }
                int count = 0;
                foreach (string f in Targets.Walk(temp))
                {
                    if (++count > MaxZipEntries || budget <= 0) { res.Partial = true; break; }
                    try
                    {
                        Digest d;
                        using (var s = new FileStream(Lp.X(f), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                            d = Digest.Read(s, MaxEntry, budget);
                        if (d.Length > MaxEntry) res.Partial = true;
                        budget -= d.Length;
                        string rel = f.Substring(temp.Length).TrimStart('\\');
                        if (Known(d)) { Bad(res, "Hash.MaDocDaBiet", L.T("Trùng mẫu mã độc đã biết (trong tệp nén: ", "Matches a known sample (inside archive: ") + rel + ")"); return; }
                        using (var ms = new MemoryStream(d.Head)) Inspect(rel, d.Head, res, depth + 1, ref budget, ms);
                        if (res.Level == Level.Malicious) return;
                    }
                    catch (IOException) { res.Partial = true; }
                    catch (UnauthorizedAccessException) { res.Partial = true; }
                }
            }
            catch (Exception ex)
            {
                if (ex is System.ComponentModel.Win32Exception || ex is IOException || ex is UnauthorizedAccessException) { res.Partial = true; return; }
                throw;
            }
            finally
            {
                try { if (Directory.Exists(Lp.X(temp))) Directory.Delete(Lp.X(temp), true); } catch (Exception) { }
            }
        }

        void Unzip(Stream whole, ScanResult res, int depth, ref long budget)
        {
            try
            {
                using (var zip = new ZipArchive(whole, ZipArchiveMode.Read, true))
                {
                    int count = 0;
                    foreach (var e in zip.Entries)
                    {
                        if (++count > MaxZipEntries || budget <= 0) { res.Partial = true; return; } // chống zip bomb
                        Digest d;
                        try { using (var s = e.Open()) d = Digest.Read(s, MaxEntry, budget); }
                        catch (InvalidDataException) { res.Partial = true; continue; } // có mật khẩu / hỏng
                        if (d.Length > MaxEntry) res.Partial = true;
                        budget -= d.Length;
                        if (Known(d)) { Bad(res, "Hash.MaDocDaBiet", L.T("Trùng mã nhận dạng của mẫu đã biết (trong tệp nén: ", "Matches a known sample (inside archive: ") + e.FullName + ")"); return; }
                        using (var ms = new MemoryStream(d.Head)) Inspect(e.FullName, d.Head, res, depth + 1, ref budget, ms);
                        if (res.Level == Level.Malicious) return;
                    }
                }
            }
            catch (InvalidDataException) { res.Partial = true; }
        }

        // Heuristic chỉ cho kết luận "Nghi ngờ", không bao giờ "Mã độc".
        void Heuristics(string name, byte[] data, ScanResult res, int depth, string where)
        {
            int score = 0;
            var why = new List<string>();
            string ext = Ext(name), file = name.Substring(name.LastIndexOfAny(new[] { '\\', '/' }) + 1);
            bool pe = IsPe(data), runnable = ExecExt.Contains(ext) || ScriptExt.Contains(ext) || ext == ".lnk";

            if (file.IndexOf('‮') >= 0) { score += 70; why.Add(L.T("Tên tệp dùng ký tự đảo chiều để giả đuôi", "File name uses a right-to-left character to fake its extension")); }
            if (runnable && LureExt.Contains(Ext(System.Text.RegularExpressions.Regex.Replace(file, @"\.[^.]*$", "").TrimEnd())))
            { score += 60; why.Add(L.T("Đuôi kép ngụy trang tài liệu", "Double extension disguised as a document")); }
            if (pe && LureExt.Contains(ext)) { score += 60; why.Add(L.T("Tệp thực thi đội lốt ", "Executable disguised as ") + ext); }
            if (ext == ".lnk")
            {
                bool ps = Has(data, Encode("powershell"));
                bool remote = Has(data, Encode("http://")) || Has(data, Encode("https://")) || Has(data, Encode("ftp://"));
                bool hiddenOrEnc = Has(data, Encode("-enc")) || Has(data, Encode("-encodedcommand")) || Has(data, Encode("hidden"))
                    || Has(data, Encode("downloadstring")) || Has(data, Encode("downloadfile")) || Has(data, Encode("iex"));
                if (ps && hiddenOrEnc)
                { score += 65; why.Add(L.T("Lối tắt chạy PowerShell ẩn/mã hóa", "Shortcut runs hidden/encoded PowerShell")); }
                else if (remote && (Has(data, Encode("mshta")) || Has(data, Encode("cmd.exe")) || Has(data, Encode("wscript"))
                    || Has(data, Encode("cscript")) || Has(data, Encode("regsvr32")) || Has(data, Encode("rundll32"))))
                { score += 60; why.Add(L.T("Lối tắt chạy lệnh từ mạng", "Shortcut runs a command from the network")); }
            }

            if (ScriptExt.Contains(ext) && data.Length <= 4 * 1024 * 1024)
            {
                string text;
                using (var r = new StreamReader(new MemoryStream(data), Encoding.UTF8, true)) text = r.ReadToEnd();
                foreach (var rule in rules.Where(x => x.Kind == "SCRIPT"))
                    try { if (rule.Rx.All(x => x.IsMatch(text))) { score += rule.Score; why.Add(rule.Name); } }
                    catch (RegexMatchTimeoutException) { res.Partial = true; }
            }
            else if (pe && !(depth == 0 && (InWindows(name) || Signature.IsTrusted(name))))
            {
                foreach (var rule in rules.Where(x => x.Kind == "PE"))
                    if (rule.Bytes.All(x => Has(data, x))) { score += rule.Score; why.Add(rule.Name); }
                if (Entropy(data) > 7.6) { score += 20; why.Add(L.T("Nội dung bị nén/mã hóa, không có chữ ký số", "Packed/encrypted content without a digital signature")); }
            }
            // Macro VBA (tệp .vba/.bas hoặc vbaProject.bin, vbaData.xml bên trong tài liệu Office)
            bool macro = ext == ".vba" || ext == ".bas" || ext == ".cls" || ext == ".frm"
                || file.IndexOf("vbaProject.bin", StringComparison.OrdinalIgnoreCase) >= 0
                || file.IndexOf("vbaData.xml", StringComparison.OrdinalIgnoreCase) >= 0;
            if (macro && data.Length <= 4 * 1024 * 1024)
            {
                string text = Encoding.GetEncoding(28591).GetString(data), wide = Encoding.Unicode.GetString(data);
                foreach (var rule in rules.Where(x => x.Kind == "MACRO"))
                    try
                    {
                        if (rule.Rx.All(x => x.IsMatch(text) || x.IsMatch(wide))) { score += rule.Score; why.Add(rule.Name); }
                    }
                    catch (RegexMatchTimeoutException) { res.Partial = true; }
            }
            if (score >= SuspiciousScore && res.Level == Level.Clean)
            {
                res.Level = Level.Suspicious;
                res.Threat = "Heuristic." + score;
                res.Detail = string.Join("; ", why) + where;
            }
        }

        static bool IsPe(byte[] d)
        {
            if (d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
            int o = BitConverter.ToInt32(d, 0x3C);
            return o > 0 && o <= d.Length - 4 && d[o] == 'P' && d[o + 1] == 'E' && d[o + 2] == 0 && d[o + 3] == 0;
        }

        static double Entropy(byte[] d)
        {
            var c = new long[256];
            foreach (byte b in d) c[b]++;
            return c.Where(n => n > 0).Sum(n => -(double)n / d.Length * Math.Log((double)n / d.Length, 2));
        }

        static bool Has(byte[] d, byte[][] anyOf) { return anyOf.Any(p => IndexOf(d, p) >= 0); }
        static int IndexOf(byte[] d, byte[] p)
        {
            int last = d.Length - p.Length;
            for (int i = 0; i <= last; i++)
            {
                i = Array.IndexOf(d, p[0], i, last - i + 1);
                if (i < 0) return -1;
                int j = 1;
                while (j < p.Length && d[i + j] == p[j]) j++;
                if (j == p.Length) return i;
            }
            return -1;
        }

        public void Dispose() { Db.Dispose(); if (amsi != IntPtr.Zero) { AmsiUninitialize(amsi); amsi = IntPtr.Zero; } }

        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string app, out IntPtr ctx);
        [DllImport("amsi.dll")] static extern void AmsiUninitialize(IntPtr ctx);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        static extern int AmsiScanBuffer(IntPtr ctx, byte[] buf, uint len, string name, IntPtr session, out int result);
    }

    /// <summary>Kiểm tra chữ ký số Authenticode (không truy cập mạng).</summary>
    static class Signature
    {
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfoW { public int Size; public IntPtr Path, File, Subject; }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            public int Size; public IntPtr Policy, Sip; public int Ui, Revocation, Union; public IntPtr File;
            public int StateAction; public IntPtr State, Url; public int Flags, UiContext; public IntPtr SigSettings;
        }
        [DllImport("wintrust.dll")]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

        public static bool IsTrusted(string path)
        {
            IntPtr p = Marshal.StringToCoTaskMemUni(Lp.X(path)), f = IntPtr.Zero;
            try
            {
                var fi = new FileInfoW { Size = Marshal.SizeOf(typeof(FileInfoW)), Path = p };
                f = Marshal.AllocHGlobal(fi.Size);
                Marshal.StructureToPtr(fi, f, false);
                var d = new TrustData { Size = Marshal.SizeOf(typeof(TrustData)), Ui = 2, Union = 1, File = f, StateAction = 1, Flags = 0x1000 };
                var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                int hr = WinVerifyTrust(new IntPtr(-1), ref action, ref d);
                d.StateAction = 2;
                WinVerifyTrust(new IntPtr(-1), ref action, ref d);
                return hr == 0;
            }
            finally { Marshal.FreeCoTaskMem(p); if (f != IntPtr.Zero) Marshal.FreeHGlobal(f); }
        }
    }
}
