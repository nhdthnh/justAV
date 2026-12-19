using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace JustAV
{
    public static class Targets
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

        public static string Downloads()
        {
            IntPtr p;
            if (SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out p) != 0) return "";
            try { return Marshal.PtrToStringUni(p); } finally { Marshal.FreeCoTaskMem(p); }
        }

        public static readonly string Temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');

        public static List<string> UserFolders()
        {
            return new[] { Downloads(), Folder(Environment.SpecialFolder.DesktopDirectory), Folder(Environment.SpecialFolder.MyDocuments),
                Folder(Environment.SpecialFolder.Startup), Folder(Environment.SpecialFolder.CommonStartup), Temp }
                .Where(x => !string.IsNullOrEmpty(x) && Directory.Exists(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        static string Folder(Environment.SpecialFolder f) { return Environment.GetFolderPath(f); }

        /// <summary>Quét nhanh: tiến trình đang chạy + mục tự khởi động + thư mục hay bị lây nhiễm.</summary>
        public static IEnumerable<string> Quick()
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string f in ProcessUtil.Pids().Select(ProcessUtil.PathOf).Where(x => x != null).Concat(RunKeys()))
                if (seen.Add(f)) yield return f;
            foreach (string d in UserFolders())
                foreach (string f in Walk(d)) yield return f;
        }

        static IEnumerable<string> RunKeys()
        {
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
                foreach (string sub in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
                    using (var k = root.OpenSubKey(sub))
                    {
                        if (k == null) continue;
                        foreach (string n in k.GetValueNames())
                        {
                            string cmd = Environment.ExpandEnvironmentVariables(Convert.ToString(k.GetValue(n)));
                            foreach (Match m in Regex.Matches(cmd, "\"([^\"]+)\"|([a-zA-Z]:\\\\.+?\\.\\w{2,4})(?=\\s|$)"))
                            {
                                string f = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                                if (File.Exists(Lp.X(f))) yield return f;
                            }
                        }
                    }
        }

        public static IEnumerable<string> Walk(string root)
        {
            if (File.Exists(Lp.X(root))) { yield return Path.GetFullPath(root); yield break; }
            var stack = new Stack<string>();
            stack.Push(Path.GetFullPath(root));
            while (stack.Count > 0)
            {
                string d = stack.Pop();
                string[] files, dirs;
                try { files = Directory.GetFiles(Lp.X(d)); dirs = Directory.GetDirectories(Lp.X(d)); }
                catch (UnauthorizedAccessException) { continue; }
                catch (IOException) { continue; }
                foreach (string f in files) yield return Lp.Strip(f);
                foreach (string s in dirs)
                {
                    // Không đi theo junction/symlink: tránh lặp vô hạn.
                    try { if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0 && !IsCloud(s)) continue; }
                    catch (IOException) { continue; }
                    catch (UnauthorizedAccessException) { continue; }
                    stack.Push(Lp.Strip(s));
                }
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        struct FindData
        {
            public uint Attr; public long C, A, W; public uint SizeHi, SizeLo, Tag, R1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Alt;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindFirstFileW(string p, out FindData d);
        [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);

        // Thư mục OneDrive cũng là reparse point (0x9000?01A) nhưng là thư mục thật.
        static bool IsCloud(string dir)
        {
            FindData d;
            IntPtr h = FindFirstFileW(Lp.X(dir), out d);
            if (h == new IntPtr(-1)) return false;
            FindClose(h);
            return (d.Tag & 0xFFFF0FFF) == 0x9000001A;
        }
    }

    public class ScanJob
    {
        readonly Engine engine;
        readonly CancellationTokenSource cts = new CancellationTokenSource();
        int scanned, errors, partial, skipped;
        public int Scanned { get { return scanned; } }
        public int Errors { get { return errors; } }
        public int Partial { get { return partial; } }
        public int Skipped { get { return skipped; } }
        public volatile string Current = "";
        public bool Cancelled { get { return cts.IsCancellationRequested; } }
        public readonly ConcurrentQueue<ScanResult> Found = new ConcurrentQueue<ScanResult>();

        public ScanJob(Engine e) { engine = e; }
        public void Cancel() { cts.Cancel(); }

        public void Run(IEnumerable<string> files)
        {
            var opt = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(2, Environment.ProcessorCount / 2)), CancellationToken = cts.Token };
            var source = Partitioner.Create(files.Where(f => !engine.InDataDir(f)), EnumerablePartitionerOptions.NoBuffering);
            try
            {
                Parallel.ForEach(source, opt, f =>
                {
                    Current = f;
                    var r = engine.ScanFile(f);
                    if (r.Level == Level.Error) Interlocked.Increment(ref errors);
                    else if (r.Level == Level.Skipped) Interlocked.Increment(ref skipped);
                    else Interlocked.Increment(ref scanned);
                    if (r.Partial) Interlocked.Increment(ref partial);
                    if (r.Level == Level.Malicious || r.Level == Level.Suspicious) Found.Enqueue(r);
                });
            }
            catch (OperationCanceledException) { }
        }
    }

    /// <summary>Item khác null nghĩa là tệp đã nằm trong cách ly.</summary>
    public class Finding { public ScanResult Result; public QItem Item; public string Error; }

    /// <summary>Theo dõi tệp mới, tiến trình mới và USB. Chạy ở user-mode: phản ứng sau khi tệp xuất hiện.</summary>
    public class Monitor : IDisposable
    {
        readonly Engine engine;
        readonly Quarantine quarantine;
        readonly List<string> folders;
        readonly bool watchUsb;
        readonly Dictionary<string, FileSystemWatcher> watchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        readonly ConcurrentDictionary<string, DateTime> pending = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> done = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly HashSet<string> drives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        HashSet<int> pids = new HashSet<int>();
        int scanned;

        public volatile bool QuarantineSuspicious = true;
        public int Scanned { get { return scanned; } }
        public event Action<Finding> Detected;
        public event Action<string> Info;

        public Monitor(Engine e, Quarantine q) : this(e, q, Targets.UserFolders(), true) { }
        public Monitor(Engine e, Quarantine q, List<string> folders, bool watchUsb)
        { engine = e; quarantine = q; this.folders = folders; this.watchUsb = watchUsb; }

        public void Start()
        {
            foreach (string f in folders) Watch(f);
            pids.UnionWith(ProcessUtil.Pids());
            if (watchUsb) foreach (string d in Removable()) { drives.Add(d); Watch(d); }
            new Thread(FileLoop) { IsBackground = true, Name = "files" }.Start();
            new Thread(ProcLoop) { IsBackground = true, Name = "procs" }.Start();
        }

        void Watch(string folder)
        {
            try
            {
                var w = new FileSystemWatcher(folder) { IncludeSubdirectories = true, InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size };
                w.Created += (s, e) => Enqueue(e.FullPath, true);
                w.Changed += (s, e) => Enqueue(e.FullPath, false);
                w.Renamed += (s, e) => Enqueue(e.FullPath, true);
                w.Error += (s, e) =>
                {
                    Raise(L.T("Quá nhiều thay đổi cùng lúc trong ", "Too many changes at once in ") + folder + L.T(" – đang kiểm tra lại tệp mới.", " – rechecking new files."));
                    ThreadPool.QueueUserWorkItem(_ => Rescan(folder));
                };
                w.EnableRaisingEvents = true;
                lock (watchers) watchers[folder] = w;
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is ArgumentException || ex is UnauthorizedAccessException)) throw;
                Raise(L.T("Không theo dõi được ", "Cannot watch ") + folder + ": " + ex.Message);
            }
        }

        void Rescan(string folder)
        {
            DateTime since = DateTime.UtcNow.AddMinutes(-10);
            foreach (string f in Targets.Walk(folder))
            {
                if (stop.WaitOne(0)) return;
                try { if (File.GetLastWriteTimeUtc(Lp.X(f)) > since || File.GetCreationTimeUtc(Lp.X(f)) > since) Enqueue(f, false); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        void Enqueue(string path, bool appeared)
        {
            if (engine.InDataDir(path)) return;
            if (Directory.Exists(Lp.X(path)))
            {
                // Cả thư mục được chuyển vào: Windows không báo từng tệp bên trong.
                if (appeared) ThreadPool.QueueUserWorkItem(_ =>
                {
                    foreach (string f in Targets.Walk(path)) { if (stop.WaitOne(0)) return; Enqueue(f, false); }
                });
                return;
            }
            // Temp thay đổi liên tục: chỉ xét loại tệp có thể gây hại.
            if (path.StartsWith(Targets.Temp + "\\", StringComparison.OrdinalIgnoreCase) && !Engine.IsRisky(path)) return;
            pending[path] = DateTime.UtcNow;
        }

        void FileLoop()
        {
            while (!stop.WaitOne(150))
                foreach (var kv in pending.ToArray())
                {
                    if (stop.WaitOne(0)) return;
                    if ((DateTime.UtcNow - kv.Value).TotalMilliseconds < 400) continue; // chờ ghi xong
                    DateTime t;
                    pending.TryRemove(kv.Key, out t);
                    if (File.Exists(Lp.X(kv.Key))) Check(kv.Key, false);
                }
        }

        void ProcLoop()
        {
            int tick = 0;
            while (!stop.WaitOne(700))
            {
                var now = new HashSet<int>(ProcessUtil.Pids());
                foreach (int pid in now.Where(x => !pids.Contains(x)))
                {
                    string path = ProcessUtil.PathOf(pid);
                    if (path != null) Check(path, true);
                }
                pids = now;
                if (watchUsb && ++tick % 4 == 0) CheckDrives();
            }
        }

        static List<string> Removable()
        {
            return DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.Name).ToList();
        }

        void CheckDrives()
        {
            List<string> now;
            try { now = Removable(); } catch (IOException) { return; }
            foreach (string d in drives.Except(now).ToList())
            {
                drives.Remove(d);
                lock (watchers) { FileSystemWatcher w; if (watchers.TryGetValue(d, out w)) { w.Dispose(); watchers.Remove(d); } }
            }
            foreach (string d in now.Where(x => drives.Add(x)).ToList())
            {
                Raise(L.T("Phát hiện USB ", "USB drive detected: ") + d + L.T(" – đang quét.", " – scanning."));
                Watch(d);
                string root = d;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    foreach (string f in Targets.Walk(root)) { if (stop.WaitOne(0)) return; Enqueue(f, false); }
                });
            }
        }

        void Check(string path, bool running)
        {
            try
            {
                var fi = new FileInfo(Lp.X(path));
                if (!fi.Exists) return;
                string stamp = fi.Length + ":" + fi.LastWriteTimeUtc.Ticks, old;
                lock (done) if (done.TryGetValue(path, out old) && old == stamp) return;
                var r = engine.ScanFile(path);
                for (int i = 0; r.Level == Level.Error && i < 5 && File.Exists(Lp.X(path)); i++)
                { if (stop.WaitOne(500)) return; r = engine.ScanFile(path); }
                if (r.Level == Level.Error)
                {
                    if (Engine.IsRisky(path) && File.Exists(Lp.X(path))) Raise(L.T("Không đọc được ", "Cannot read ") + path + ": " + r.Detail);
                    return;
                }
                Interlocked.Increment(ref scanned);
                QItem item = null; string error = null;
                bool bad = r.Level == Level.Malicious, sus = r.Level == Level.Suspicious;
                // Cách ly trước, hỏi sau. Riêng chương trình đang chạy mà chỉ "nghi ngờ" thì hỏi trước: tắt nhầm sẽ mất việc đang làm.
                if (bad || (sus && QuarantineSuspicious && !running))
                {
                    try { item = quarantine.Add(r); }
                    catch (IOException ex) { error = ex.Message; }
                    catch (UnauthorizedAccessException ex) { error = ex.Message; }
                    if (error != null && !File.Exists(Lp.X(path))) return; // luồng kia (hoặc antivirus khác) đã xử lý xong
                }
                // Không ghi nhớ mã độc: nếu chưa cách ly được, lần chạy sau vẫn phải cảnh báo.
                if (!bad && item == null) lock (done) { if (done.Count > 5000) done.Clear(); done[path] = stamp; }
                if (bad || sus)
                { var h = Detected; if (h != null) h(new Finding { Result = r, Item = item, Error = error }); }
            }
            catch (Exception ex) { Raise(L.T("Lỗi khi kiểm tra ", "Error checking ") + path + ": " + ex.Message); } // luồng giám sát không được chết
        }

        void Raise(string s) { var h = Info; if (h != null) h(s); }

        public void Dispose()
        {
            stop.Set();
            lock (watchers) { foreach (var w in watchers.Values) w.Dispose(); watchers.Clear(); }
        }
    }
}
