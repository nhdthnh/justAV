using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace JustAV
{
    /// <summary>
    /// Quét tiến trình đang chạy: tệp chính, các mô-đun đã nạp và bộ nhớ riêng (phát hiện PE nhúng / mẫu thử
    /// nằm trong heap hoặc vùng thực thi). Chạy user-mode, chỉ đọc bộ nhớ tiến trình mà tài khoản hiện tại
    /// có quyền đọc; tiến trình bảo vệ (hệ thống, antivirus khác) sẽ bị bỏ qua khi bị từ chối truy cập.
    /// </summary>
    public static class MemoryScan
    {
        const uint PROCESS_QUERY_INFORMATION = 0x0400, PROCESS_VM_READ = 0x0010;
        const uint MEM_COMMIT = 0x1000, MEM_PRIVATE = 0x20000, PAGE_GUARD = 0x100, PAGE_NOACCESS = 0x01;
        const long RegionCap = 8L * 1024 * 1024, ProcessBudget = 96L * 1024 * 1024, TotalBudget = 512L * 1024 * 1024;

        [StructLayout(LayoutKind.Sequential)]
        struct MBI
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI info, UIntPtr len);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);

        static int IndexOf(byte[] data, int start, int end, byte[] pat)
        {
            int last = end - pat.Length;
            for (int i = start; i <= last; i++)
            {
                if (data[i] != pat[0]) continue;
                int j = 1;
                while (j < pat.Length && data[i + j] == pat[j]) j++;
                if (j == pat.Length) return i;
            }
            return -1;
        }

        static bool LooksPe(byte[] b, int off, int end)
        {
            if (off + 0x40 > end || b[off] != 'M' || b[off + 1] != 'Z') return false;
            int lfanew = BitConverter.ToInt32(b, off + 0x3C);
            if (lfanew <= 0 || off + lfanew + 4 > end) return false;
            return b[off + lfanew] == 'P' && b[off + lfanew + 1] == 'E' && b[off + lfanew + 2] == 0 && b[off + lfanew + 3] == 0;
        }

        /// <summary>Quét toàn bộ tiến trình có thể đọc được. processes/regions là số tiến trình và vùng nhớ đã xem xét.</summary>
        public static List<ScanResult> Scan(Engine engine, out int processes, out int regions)
        {
            var found = new List<ScanResult>();
            processes = 0; regions = 0;
            int self = Process.GetCurrentProcess().Id;
            long total = TotalBudget;
            var fileSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Process[] all;
            try { all = Process.GetProcesses(); } catch (Exception) { return found; }
            foreach (Process proc in all)
            {
                try
                {
                    int pid = proc.Id;
                    if (pid == self || pid <= 4) continue;
                    processes++;
                    int r;
                    found.AddRange(ScanPid(engine, proc, pid, fileSeen, ref total, out r));
                    regions += r;
                }
                catch (Exception ex) { if (!(ex is InvalidOperationException || ex is Win32Exception || ex is NotSupportedException)) throw; }
                finally { proc.Dispose(); }
            }
            return found;
        }

        /// <summary>Quét một tiến trình (kiểm thử được với mã tiến trình cụ thể).</summary>
        public static List<ScanResult> ScanPid(Engine engine, int pid, out int regions)
        {
            long total = TotalBudget;
            Process proc;
            try { proc = Process.GetProcessById(pid); }
            catch (ArgumentException) { regions = 0; return new List<ScanResult>(); }
            try { return ScanPid(engine, proc, pid, new HashSet<string>(StringComparer.OrdinalIgnoreCase), ref total, out regions); }
            finally { proc.Dispose(); }
        }

        static List<ScanResult> ScanPid(Engine engine, Process proc, int pid, HashSet<string> fileSeen, ref long totalBudget, out int regions)
        {
            var found = new List<ScanResult>();
            regions = 0;
            string exe = null;
            try { exe = ProcessUtil.PathOf(pid); } catch (Exception) { }
            string label = exe ?? proc.ProcessName;
            // Tệp chính: chỉ quét nếu chưa ký số đáng tin (tránh đọc lại mọi chương trình hệ thống).
            if (!string.IsNullOrEmpty(exe) && File.Exists(Lp.X(exe)) && !Engine.InWindows(exe) && !engine.InDataDir(exe) && fileSeen.Add(exe))
            {
                bool trusted = false;
                try { trusted = Signature.IsTrusted(exe); } catch (Exception) { }
                if (!trusted) AddIfBad(found, engine.ScanFile(exe));
            }

            // Mô-đun đã nạp (DLL) ngoài thư mục Windows, chưa ký số
            try
            {
                foreach (ProcessModule m in proc.Modules)
                {
                    string mp = m.FileName;
                    if (string.IsNullOrEmpty(mp) || Engine.InWindows(mp) || engine.InDataDir(mp) || !fileSeen.Add(mp)) continue;
                    try { if (Signature.IsTrusted(mp)) continue; } catch (Exception) { }
                    if (File.Exists(Lp.X(mp))) AddIfBad(found, engine.ScanFile(mp));
                }
            }
            catch (Exception ex) { if (!(ex is Win32Exception || ex is InvalidOperationException || ex is NotSupportedException)) throw; }

            // Bộ nhớ riêng: tìm PE nhúng / mẫu thử nằm trong heap hoặc vùng thực thi.
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
                if (h == IntPtr.Zero) return found;
                long budget = ProcessBudget;
                IntPtr addr = IntPtr.Zero;
                long maxAddr = IntPtr.Size == 8 ? 0x7FFFFFFF0000L : 0x7FFF0000L;
                byte[] markAscii = Encoding.ASCII.GetBytes(Engine.TestMarker), markUni = Encoding.Unicode.GetBytes(Engine.TestMarker);
                bool memHit = false;
                while ((long)addr < maxAddr && budget > 0 && totalBudget > 0 && !memHit)
                {
                    MBI m;
                    if (VirtualQueryEx(h, addr, out m, (UIntPtr)Marshal.SizeOf(typeof(MBI))) == IntPtr.Zero) break;
                    long baseAddr = (long)m.BaseAddress, size = (long)m.RegionSize;
                    if (size <= 0) break;
                    long next = baseAddr + size;
                    if (next <= (long)addr) break;
                    addr = (IntPtr)next;
                    if (m.State != MEM_COMMIT || m.Type != MEM_PRIVATE) continue;
                    uint prot = m.Protect & 0xFF;
                    if (prot == PAGE_NOACCESS || (m.Protect & PAGE_GUARD) != 0) continue;
                    bool readable = prot == 0x02 || prot == 0x04 || prot == 0x08 || prot == 0x20 || prot == 0x40 || prot == 0x80;
                    if (!readable || size < 0x1000) continue;
                    int len = (int)Math.Min(size, Math.Min(RegionCap, Math.Min(budget, totalBudget)));
                    if (len < 2) continue;
                    var buf = new byte[len];
                    UIntPtr read;
                    if (!ReadProcessMemory(h, m.BaseAddress, buf, (UIntPtr)(uint)len, out read)) continue;
                    int got = (int)read.ToUInt64();
                    if (got <= 0) continue;
                    budget -= got; totalBudget -= got; regions++;

                    int hit = IndexOf(buf, 0, got, markAscii);
                    if (hit < 0) hit = IndexOf(buf, 0, got, markUni);
                    if (hit >= 0)
                    {
                        found.Add(new ScanResult { Path = "PID " + pid + " (" + label + ")", Level = Level.Malicious, NoFile = true,
                            Threat = "Memory.MaDocTrongBoNho", Detail = L.T("Phát hiện mẫu mã độc thử nghiệm nằm trong bộ nhớ tiến trình.", "Found the test malware marker in process memory.") });
                        memHit = true; break;
                    }

                    // Tìm PE nhúng trong bộ nhớ (shellcode/reflective DLL); tối đa vài tệp PE mỗi vùng.
                    int peTries = 0, from = 0;
                    while (from + 0x40 <= got && peTries < 4)
                    {
                        int mz = IndexOf(buf, from, got, new byte[] { (byte)'M', (byte)'Z' });
                        if (mz < 0) break;
                        from = mz + 2;
                        peTries++;
                        if (!LooksPe(buf, mz, got)) continue;
                        int sliceLen = Math.Min(got - mz, 2 * 1024 * 1024);
                        var slice = new byte[sliceLen];
                        Buffer.BlockCopy(buf, mz, slice, 0, sliceLen);
                        var r = engine.ScanBytes("memory-" + pid + ".exe", slice);
                        if (r.Level == Level.Malicious || r.Level == Level.Suspicious)
                        {
                            r.Path = "PID " + pid + " (" + label + ")";
                            r.NoFile = true;
                            r.Detail = L.T("PE nhúng trong bộ nhớ: ", "PE image in memory: ") + r.Detail;
                            found.Add(r);
                            memHit = true; break;
                        }
                    }
                }
            }
            catch (Exception ex) { if (!(ex is Win32Exception || ex is InvalidOperationException || ex is NotSupportedException || ex is UnauthorizedAccessException)) throw; }
            finally { if (h != IntPtr.Zero) CloseHandle(h); }
            return found;
        }

        static void AddIfBad(List<ScanResult> found, ScanResult r)
        {
            if (r != null && (r.Level == Level.Malicious || r.Level == Level.Suspicious)) found.Add(r);
        }
    }
}
