using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>
    /// Tự bảo vệ ở mức người dùng: nếu justAV đang được cài và bị xóa khỏi mục khởi động cùng Windows thì
    /// tự thêm lại. Kết hợp với dịch vụ canh gác tùy chọn (ServiceHost) để khởi động lại khi bị tắt.
    /// </summary>
    public class Watchdog : IDisposable
    {
        readonly Core core;
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        bool logged;

        public Watchdog(Core core) { this.core = core; }

        public void Start()
        {
            if (!Setup.Installed || core.Get("selfProtect", "1") != "1") return;
            new Thread(Loop) { IsBackground = true, Name = "watchdog" }.Start();
        }

        void Loop()
        {
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            string want = "\"" + exe + "\" /minimized";
            while (!stop.WaitOne(5000))
            {
                try
                {
                    if (core.Get("selfProtect", "1") != "1") continue;
                    using (var k = Registry.CurrentUser.OpenSubKey(Setup.RunKey, true))
                    {
                        string cur = k == null ? null : Convert.ToString(k.GetValue(Setup.RunName));
                        if (cur != want)
                        {
                            using (var w = Registry.CurrentUser.CreateSubKey(Setup.RunKey)) w.SetValue(Setup.RunName, want);
                            if (!logged) { logged = true; core.Log(L.T("Tự bảo vệ", "Self-protect"), L.T("Đã khôi phục mục khởi động cùng Windows bị xóa.", "Restored the Windows startup entry that had been removed.")); }
                        }
                    }
                }
                catch (Exception ex) { if (!(ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)) throw; }
            }
        }

        public void Dispose() { stop.Set(); }
    }

    /// <summary>
    /// Dịch vụ Windows tùy chọn "justAVWatchdog" (cần quyền quản trị để cài): chạy trước khi đăng nhập,
    /// canh tiến trình justAV trong từng phiên người dùng và khởi động lại ngay nếu nó bị tắt.
    /// Dịch vụ chỉ canh gác, không quét trùng với ứng dụng.
    /// </summary>
    public static class ServiceHost
    {
        const string Name = "justAVWatchdog";
        delegate void ServiceMainDelegate(int argc, IntPtr argv);
        delegate int HandlerDelegate(int control, int eventType, IntPtr eventData, IntPtr context);
        [StructLayout(LayoutKind.Sequential)]
        struct ServiceTableEntry { public IntPtr name; public IntPtr proc; }
        [StructLayout(LayoutKind.Sequential)]
        struct ServiceStatus { public int type, state, controls, win32Exit, serviceExit, checkpoint, waitHint; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WtsSessionInfo { public int SessionId; public string WinStationName; public int State; }
        [StructLayout(LayoutKind.Sequential)]
        struct ProcessInfo { public IntPtr hProcess, hThread; public int pid, tid; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct StartupInfo
        {
            public int cb; public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool StartServiceCtrlDispatcher(IntPtr table);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr RegisterServiceCtrlHandlerEx(string name, HandlerDelegate handler, IntPtr context);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool DestroyEnvironmentBlock(IntPtr env);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUser(IntPtr token, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, int flags, IntPtr env, string dir, ref StartupInfo si, out ProcessInfo pi);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManager(string machine, string db, int access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenService(IntPtr scm, string name, int access);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);

        static readonly ManualResetEvent StopEvent = new ManualResetEvent(false);
        static ServiceMainDelegate mainDelegate;
        static HandlerDelegate handlerDelegate;
        static IntPtr statusHandle = IntPtr.Zero;
        static string logFile;

        public static bool IsAdmin()
        {
            try { using (var id = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
            catch (Exception) { return false; }
        }

        /// <summary>Dịch vụ justAVWatchdog đã được cài chưa.</summary>
        public static bool IsInstalled()
        {
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name)) return k != null; }
            catch (Exception) { return false; }
        }

        /// <summary>Dịch vụ canh gác đang chạy (hoặc đang khởi động). Đã cài chưa chắc đã chạy.</summary>
        public static bool IsRunning() { return IsRunning(Name); }

        /// <summary>Hỏi SCM trạng thái dịch vụ, không cần quyền quản trị.</summary>
        public static bool IsRunning(string service)
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001); // SC_MANAGER_CONNECT
            if (scm == IntPtr.Zero) return false;
            try
            {
                IntPtr h = OpenService(scm, service, 0x0004); // SERVICE_QUERY_STATUS
                if (h == IntPtr.Zero) return false;
                try { ServiceStatus st; return QueryServiceStatus(h, out st) && (st.state == 4 || st.state == 2); } // RUNNING, START_PENDING
                finally { CloseServiceHandle(h); }
            }
            finally { CloseServiceHandle(scm); }
        }

        static void Log(string s)
        {
            try
            {
                if (logFile == null) logFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"justAV\service.log");
                string dir = Path.GetDirectoryName(logFile);
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                File.AppendAllText(logFile, DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss") + "\t" + s + Environment.NewLine);
            }
            catch (Exception) { }
        }

        /// <summary>Điểm vào "justAV.exe /service": chạy vòng lặp dịch vụ.</summary>
        public static int Run()
        {
            mainDelegate = ServiceMain;
            IntPtr table = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ServiceTableEntry)) * 2);
            try
            {
                var e = new ServiceTableEntry { name = Marshal.StringToHGlobalUni(Name), proc = Marshal.GetFunctionPointerForDelegate(mainDelegate) };
                Marshal.StructureToPtr(e, table, false);
                Marshal.StructureToPtr(new ServiceTableEntry(), (IntPtr)((long)table + Marshal.SizeOf(typeof(ServiceTableEntry))), false);
                bool ok = StartServiceCtrlDispatcher(table);
                if (e.name != IntPtr.Zero) Marshal.FreeHGlobal(e.name);
                return ok ? 0 : 1;
            }
            finally { Marshal.FreeHGlobal(table); }
        }

        static void ServiceMain(int argc, IntPtr argv)
        {
            handlerDelegate = Handler;
            statusHandle = RegisterServiceCtrlHandlerEx(Name, handlerDelegate, IntPtr.Zero);
            if (statusHandle == IntPtr.Zero) return;
            var st = new ServiceStatus { type = 0x10, state = 2, controls = 0, waitHint = 3000 };
            SetServiceStatus(statusHandle, ref st); // START_PENDING
            st.state = 4; st.controls = 1; st.waitHint = 0; // RUNNING, ACCEPT_STOP
            SetServiceStatus(statusHandle, ref st);
            Log("Service started.");
            while (!StopEvent.WaitOne(4000)) { try { EnsureAgents(); } catch (Exception ex) { Log("Ensure error: " + ex.Message); } }
            st.state = 1; st.controls = 0; // STOPPED
            SetServiceStatus(statusHandle, ref st);
            Log("Service stopped.");
        }

        static int Handler(int control, int eventType, IntPtr eventData, IntPtr context)
        {
            if (control == 1) // SERVICE_CONTROL_STOP
            {
                var st = new ServiceStatus { type = 0x10, state = 3, controls = 1, waitHint = 5000 }; // STOP_PENDING
                SetServiceStatus(statusHandle, ref st);
                StopEvent.Set();
            }
            return 0;
        }

        /// <summary>Mỗi phiên đang đăng nhập: nếu chưa có justAV thì khởi động nó trong phiên đó.</summary>
        static void EnsureAgents()
        {
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            int self = Process.GetCurrentProcess().Id;
            var running = new HashSet<int>();
            foreach (var p in Process.GetProcessesByName("justAV"))
            {
                try { if (p.Id != self) running.Add(p.SessionId); } catch (Exception) { }
                finally { p.Dispose(); }
            }
            IntPtr buf; int count;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buf, out count)) return;
            try
            {
                int size = Marshal.SizeOf(typeof(WtsSessionInfo));
                for (int i = 0; i < count; i++)
                {
                    var si = (WtsSessionInfo)Marshal.PtrToStructure((IntPtr)((long)buf + i * size), typeof(WtsSessionInfo));
                    if (si.State != 0 || si.SessionId <= 0 || running.Contains(si.SessionId)) continue;
                    StartInSession(exe, si.SessionId);
                }
            }
            finally { WTSFreeMemory(buf); }
        }

        static void StartInSession(string exe, int sessionId)
        {
            IntPtr token, env;
            if (!WTSQueryUserToken(sessionId, out token)) return;
            try
            {
                if (!CreateEnvironmentBlock(out env, token, false)) env = IntPtr.Zero;
                try
                {
                    var si = new StartupInfo(); si.cb = Marshal.SizeOf(typeof(StartupInfo));
                    si.lpDesktop = "winsta0\\default";
                    var cmd = new StringBuilder("\"" + exe + "\" /minimized");
                    ProcessInfo pi;
                    bool ok = CreateProcessAsUser(token, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x00000400, env, Path.GetDirectoryName(exe), ref si, out pi);
                    if (ok)
                    {
                        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                        Log("Restarted justAV in session " + sessionId + ".");
                    }
                    else Log("CreateProcessAsUser failed for session " + sessionId + ", error " + Marshal.GetLastWin32Error());
                }
                finally { if (env != IntPtr.Zero) DestroyEnvironmentBlock(env); }
            }
            finally { CloseHandle(token); }
        }

        // ---------- Cài / gỡ dịch vụ (cần UAC) ----------
        public static int Manage(string action)
        {
            if (!IsAdmin())
            {
                try
                {
                    var p = Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "/service " + action) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                    using (p) { p.WaitForExit(120000); return p.ExitCode; }
                }
                catch (System.ComponentModel.Win32Exception ex) { if (ex.NativeErrorCode == 1223) return 1223; throw; }
            }
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            if (action == "install")
            {
                string bin = "\"\\\"" + exe + "\\\" /service\"";
                if (Sc("create " + Name + " binPath= " + bin + " start= auto DisplayName= \"justAV Watchdog\"") != 0)
                    Sc("config " + Name + " binPath= " + bin + " start= auto");
                Sc("description " + Name + " \"Restarts justAV if it is stopped. Managed by justAV.\"");
                Sc("failure " + Name + " reset= 0 actions= restart/5000/restart/5000/restart/5000");
                return Sc("start " + Name);
            }
            if (action == "start") return IsRunning() ? 0 : Sc("start " + Name);
            if (action == "uninstall")
            {
                if (!IsInstalled()) return 0;
                Sc("stop " + Name);
                // sc stop trả về ngay khi dịch vụ còn đang dừng: chờ dịch vụ dừng hẳn rồi mới xóa.
                for (int i = 0; i < 30; i++)
                {
                    if (Sc("delete " + Name) == 0) return 0;
                    Thread.Sleep(500);
                }
                return 1;
            }
            return 2;
        }

        static int Sc(string args)
        {
            try
            {
                using (var p = Process.Start(new ProcessStartInfo("sc.exe", args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }))
                {
                    p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(30000)) { try { p.Kill(); } catch (Exception) { } return 1; }
                    return p.ExitCode;
                }
            }
            catch (Exception) { return 1; }
        }
    }

    /// <summary>
    /// Đăng ký justAV vào Windows Security Center ở mức tốt nhất có thể (WMI root\SecurityCenter2).
    /// Lưu ý: Windows 10/11 chỉ hiển thị đầy đủ sản phẩm bảo mật bên thứ ba khi được Microsoft chứng nhận;
    /// lệnh này không thay thế chứng nhận đó và có thể bị Windows bỏ qua.
    /// </summary>
    public static class SecurityCenter
    {
        const string ProviderGuid = "{7C5B6E10-4A1D-4C2B-9F0E-0B6A7D5E3C21}";

        static ManagementScope Scope()
        {
            var scope = new ManagementScope(@"\\.\root\SecurityCenter2");
            scope.Connect();
            return scope;
        }

        /// <summary>Windows Security Center hiện có bản ghi "justAV" không.</summary>
        public static bool IsRegistered()
        {
            try
            {
                var scope = Scope();
                var cls = new ManagementClass(scope, new ManagementPath("AntiVirusProduct"), null);
                foreach (ManagementObject old in cls.GetInstances())
                    using (old) if (Convert.ToString(old["displayName"]) == "justAV") return true;
                return false;
            }
            catch (Exception) { return false; }
        }

        public static int Manage(string action)
        {
            if (!ServiceHost.IsAdmin())
            {
                try
                {
                    var p = Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "/securitycenter " + action) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                    using (p) { if (p == null || !p.WaitForExit(60000)) return 1; return p.ExitCode; }
                }
                catch (System.ComponentModel.Win32Exception ex) { return ex.NativeErrorCode == 1223 ? 1223 : 1; }
            }
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                var scope = Scope();
                var cls = new ManagementClass(scope, new ManagementPath("AntiVirusProduct"), null);
                foreach (ManagementObject old in cls.GetInstances())
                    using (old) if (Convert.ToString(old["displayName"]) == "justAV") old.Delete();
                if (action == "unregister") return 0;
                if (action != "register") return 2;
                using (var inst = cls.CreateInstance())
                {
                    inst["displayName"] = "justAV";
                    inst["instanceGuid"] = ProviderGuid;
                    inst["pathToSignedProductExe"] = exe;
                    inst["pathToSignedReportingExe"] = exe;
                    inst["productState"] = (uint)266240; // 0x41000: đang bật, định nghĩa đã cập nhật
                    inst["timestamp"] = DateTime.Now.ToString("yyyyMMddHHmmss");
                    inst.Put();
                }
                return 0;
            }
            catch (Exception) { return 1; }
        }
    }
}
