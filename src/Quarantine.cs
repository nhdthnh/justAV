using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace JustAV
{
    public class QItem { public string Id, OriginalPath, Threat, Sha256; public DateTime When; }

    /// <summary>Kho cách ly: nội dung được xáo mã để không thể chạy, có thể khôi phục.</summary>
    public class Quarantine
    {
        readonly string dir;
        readonly object gate = new object();
        public Quarantine(string dataDir) { dir = Path.Combine(dataDir, "Quarantine"); Directory.CreateDirectory(dir); }

        string Body(string id) { return Path.Combine(dir, id + ".bin"); }
        string Meta(string id) { return Path.Combine(dir, id + ".meta"); }

        /// <summary>Ném IOException/UnauthorizedAccessException nếu không cách ly được; khi đó tệp gốc còn nguyên.</summary>
        public QItem Add(ScanResult r)
        {
            string path = Path.GetFullPath(r.Path);
            if (Engine.InWindows(path))
                throw new IOException(L.T("Tệp nằm trong thư mục Windows; hãy xử lý bằng Windows Security để tránh hỏng hệ thống.", "The file is in the Windows folder; handle it with Windows Security to avoid breaking the system."));
            lock (gate)
            {
                string id = Guid.NewGuid().ToString("N");
                var key = new byte[32];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(key);
                try
                {
                    string sha = Copy(path, Body(id), key, true);
                    if (r.Sha256 != "" && sha != r.Sha256) throw new IOException(L.T("Tệp đã thay đổi sau khi quét; hãy quét lại.", "The file changed after the scan; scan again."));
                    var item = new QItem { Id = id, OriginalPath = path, Threat = r.Threat, Sha256 = sha, When = DateTime.Now };
                    File.WriteAllLines(Lp.X(Meta(id)), new[] { path, r.Threat, sha, item.When.ToString("o"), Convert.ToBase64String(key) }, Encoding.UTF8);
                    ProcessUtil.KillByPath(path);
                    DeleteWithRetry(path);
                    return item;
                }
                catch { File.Delete(Lp.X(Body(id))); File.Delete(Lp.X(Meta(id))); throw; }
            }
        }

        public List<QItem> List()
        {
            var list = new List<QItem>();
            foreach (string f in Directory.GetFiles(dir, "*.meta"))
                try
                {
                    string[] m = File.ReadAllLines(Lp.X(f), Encoding.UTF8);
                    list.Add(new QItem { Id = Path.GetFileNameWithoutExtension(f), OriginalPath = m[0], Threat = m[1], Sha256 = m[2],
                        When = DateTime.Parse(m[3], null, System.Globalization.DateTimeStyles.RoundtripKind) });
                }
                catch (Exception ex) { if (!(ex is IOException || ex is FormatException || ex is IndexOutOfRangeException)) throw; }
            return list.OrderByDescending(x => x.When).ToList();
        }

        public void Restore(QItem q)
        {
            lock (gate)
            {
                if (File.Exists(Lp.X(q.OriginalPath))) throw new IOException(L.T("Đã có tệp khác tại vị trí gốc: ", "Another file already exists at the original location: ") + q.OriginalPath);
                Directory.CreateDirectory(Lp.X(Path.GetDirectoryName(q.OriginalPath)));
                byte[] key = Convert.FromBase64String(File.ReadAllLines(Lp.X(Meta(q.Id)), Encoding.UTF8)[4]);
                string sha = Copy(Body(q.Id), q.OriginalPath, key, false);
                if (sha != q.Sha256) { File.Delete(Lp.X(q.OriginalPath)); throw new IOException(L.T("Bản cách ly bị hỏng, không thể khôi phục.", "The quarantined copy is damaged and cannot be restored.")); }
                Delete(q);
            }
        }

        public void Delete(QItem q) { lock (gate) { File.Delete(Lp.X(Body(q.Id))); File.Delete(Lp.X(Meta(q.Id))); } }

        // Trả về SHA-256 của nội dung gốc (chưa xáo).
        static string Copy(string from, string to, byte[] key, bool hashInput)
        {
            using (var sha = SHA256.Create())
            {
                using (var i = new FileStream(Lp.X(from), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var o = new FileStream(Lp.X(to), FileMode.CreateNew, FileAccess.Write))
                {
                    var b = new byte[1 << 16]; long pos = 0; int n;
                    while ((n = i.Read(b, 0, b.Length)) > 0)
                    {
                        if (hashInput) sha.TransformBlock(b, 0, n, null, 0);
                        for (int k = 0; k < n; k++) b[k] ^= key[(pos + k) % key.Length];
                        if (!hashInput) sha.TransformBlock(b, 0, n, null, 0);
                        o.Write(b, 0, n);
                        pos += n;
                    }
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }

        static void DeleteWithRetry(string path)
        {
            for (int i = 0; ; i++)
                try
                {
                    File.SetAttributes(Lp.X(path), FileAttributes.Normal);
                    File.Delete(Lp.X(path));
                    return;
                }
                catch (Exception ex)
                {
                    if (i >= 10 || !(ex is IOException || ex is UnauthorizedAccessException)) throw;
                    Thread.Sleep(200);
                }
        }
    }

    public static class ProcessUtil
    {
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);

        [DllImport("psapi.dll")] static extern bool EnumProcesses([Out] int[] ids, int bytes, out int needed);
        public static int[] Pids()
        {
            for (int size = 1024; ; size *= 2)
            {
                var ids = new int[size]; int n;
                if (!EnumProcesses(ids, size * 4, out n)) return new int[0];
                if (n < size * 4) { Array.Resize(ref ids, n / 4); return ids; }
            }
        }

        public static string PathOf(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(2048); int n = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }

        public static void KillByPath(string path)
        {
            int self = Process.GetCurrentProcess().Id;
            foreach (int pid in Pids())
            {
                if (pid == self || !string.Equals(PathOf(pid), path, StringComparison.OrdinalIgnoreCase)) continue;
                try { using (var p = Process.GetProcessById(pid)) { p.Kill(); p.WaitForExit(3000); } }
                catch (ArgumentException) { }                    // đã thoát
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { } // thiếu quyền: bước xóa sẽ báo lỗi
            }

        }

        /// <summary>Dừng một tiến trình theo pid. Trả về true nếu đã thoát.</summary>
        public static bool Kill(int pid)
        {
            try { using (var p = Process.GetProcessById(pid)) { p.Kill(); return p.WaitForExit(3000); } }
            catch (ArgumentException) { return true; }            // đã thoát
            catch (InvalidOperationException) { return true; }
            catch (System.ComponentModel.Win32Exception) { return false; } // thiếu quyền
        }

        // ----- Restart Manager: tìm tiến trình đang giữ một tệp (để truy thủ phạm mã hóa tống tiền) -----
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)] static extern int RmStartSession(out uint handle, int flags, string key);
        [DllImport("rstrtmgr.dll")] static extern int RmEndSession(uint handle);
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        static extern int RmRegisterResources(uint handle, uint nFiles, string[] files, uint nApps, IntPtr apps, uint nServices, string[] services);
        [DllImport("rstrtmgr.dll")]
        static extern int RmGetList(uint handle, out uint needed, ref uint count, [In, Out] RmProcessInfo[] info, ref uint reasons);

        [StructLayout(LayoutKind.Sequential)]
        struct RmUniqueProcess { public int Pid; public System.Runtime.InteropServices.ComTypes.FILETIME Started; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct RmProcessInfo
        {
            public RmUniqueProcess Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string AppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string ServiceShortName;
            public int AppType; public uint AppStatus; public uint SessionId; [MarshalAs(UnmanagedType.Bool)] public bool Restartable;
        }

        /// <summary>Các pid đang mở (hoặc vừa mở) tệp này. Rỗng nếu không xác định được.</summary>
        public static int[] UsingFile(string path)
        {
            uint handle; if (RmStartSession(out handle, 0, Guid.NewGuid().ToString("N")) != 0) return new int[0];
            try
            {
                if (RmRegisterResources(handle, 1, new[] { path }, 0, IntPtr.Zero, 0, null) != 0) return new int[0];
                uint needed = 0, count = 0, reasons = 0;
                int rc = RmGetList(handle, out needed, ref count, null, ref reasons);
                if (needed == 0) return new int[0];
                var info = new RmProcessInfo[needed]; count = needed;
                rc = RmGetList(handle, out needed, ref count, info, ref reasons);
                if (rc != 0) return new int[0];
                return info.Take((int)count).Select(x => x.Process.Pid).ToArray();
            }
            catch (DllNotFoundException) { return new int[0]; }
            finally { RmEndSession(handle); }
        }
    }
}
