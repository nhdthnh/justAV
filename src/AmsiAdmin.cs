using System;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>
    /// Đăng ký / gỡ AMSI provider (JustAV.Amsi.dll) với Windows. AMSI provider là một COM in-proc server
    /// chạy trong tiến trình gọi (PowerShell, VBScript, JScript, mshta, Office…), nên phải cài DLL cạnh justAV.exe
    /// và ghi khóa COM + khóa HKLM\SOFTWARE\Microsoft\AMSI\Providers (cần quyền quản trị).
    /// </summary>
    public static class AmsiAdmin
    {
        public const string Clsid = "{8E4B2A11-7C3D-4F26-9B5A-1D6E8F0A2C47}";
        public const string DllName = "JustAV.Amsi.dll";
        const string ClassName = "JustAV.Amsi.AmsiProvider";
        const string AssemblyName = "JustAV.Amsi, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null";

        static RegistryView[] Views()
        {
            return Environment.Is64BitOperatingSystem
                ? new[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new[] { RegistryView.Registry32 };
        }

        public static bool IsInstalled()
        {
            try
            {
                foreach (var view in Views())
                    using (var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    using (var k = root.OpenSubKey(@"SOFTWARE\Microsoft\AMSI\Providers\" + Clsid))
                        if (k == null) return false;
                return true;
            }
            catch (Exception) { return false; }
        }

        public static string DllPath() { return Path.Combine(Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName), DllName); }

        const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern bool MoveFileEx(string existing, string target, int flags);

        /// <summary>DLL đang được PowerShell/Office nạp nên không xóa được ngay: hẹn Windows xóa khi khởi động lại.</summary>
        public static void DeleteOnReboot(string file)
        {
            try { MoveFileEx(file, null, MOVEFILE_DELAY_UNTIL_REBOOT); }
            catch (Exception) { }
        }

        /// <summary>Người dùng bấm nút: tự nâng quyền (UAC) nếu cần rồi cài/gỡ. Trả về 0 nếu thành công, 1223 nếu hủy UAC.</summary>
        public static int Manage(string action)
        {
            if (action != "install" && action != "uninstall") return 2;
            if (!ServiceHost.IsAdmin())
            {
                try
                {
                    var p = Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "/amsi " + action) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                    using (p) { if (!p.WaitForExit(60000)) return 1; return p.ExitCode; }
                }
                catch (System.ComponentModel.Win32Exception ex) { return ex.NativeErrorCode == 1223 ? 1223 : 1; }
            }
            return Execute(action);
        }

        static int Execute(string action)
        {
            try
            {
                string dll = DllPath();
                if (action == "install" && !File.Exists(dll)) return 1;
                foreach (var view in Views())
                    using (var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    {
                        if (action == "install")
                        {
                            using (var k = root.CreateSubKey(@"SOFTWARE\Microsoft\AMSI\Providers\" + Clsid))
                                if (k != null) k.SetValue("", "justAV");
                            using (var k = root.CreateSubKey(@"SOFTWARE\Classes\CLSID\" + Clsid))
                                if (k != null) k.SetValue("", "justAV AMSI Provider");
                            using (var k = root.CreateSubKey(@"SOFTWARE\Classes\CLSID\" + Clsid + @"\InprocServer32"))
                            {
                                if (k == null) return 1;
                                k.SetValue("", Path.Combine(Environment.SystemDirectory, "mscoree.dll"));
                                k.SetValue("ThreadingModel", "Both");
                                k.SetValue("Class", ClassName);
                                k.SetValue("Assembly", AssemblyName);
                                k.SetValue("RuntimeVersion", "v4.0.30319");
                                k.SetValue("CodeBase", new Uri(dll).AbsoluteUri);
                            }
                        }
                        else
                        {
                            TryDelete(root, @"SOFTWARE\Classes\CLSID\" + Clsid);
                            TryDelete(root, @"SOFTWARE\Microsoft\AMSI\Providers\" + Clsid);
                        }
                    }
                return 0;
            }
            catch (Exception) { return 1; }
        }

        static void TryDelete(RegistryKey root, string sub)
        {
            try { root.DeleteSubKeyTree(sub, false); }
            catch (Exception) { }
        }
    }

    /// <summary>Dọn các thành phần cần quyền quản trị khi gỡ justAV (dịch vụ canh gác, AMSI, hosts, Security Center) trong một lần UAC.</summary>
    public static class Cleanup
    {
        public static bool Needed
        {
            get
            {
                try { return ServiceHost.IsInstalled() || AmsiAdmin.IsInstalled() || WebGuard.IsApplied() || SecurityCenter.IsRegistered(); }
                catch (Exception) { return false; }
            }
        }

        public static void RunElevated()
        {
            try
            {
                var p = Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "/cleanup") { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                using (p) { if (p != null) p.WaitForExit(90000); }
            }
            catch (Exception) { } // người dùng hủy UAC hoặc không có quyền: vẫn tiếp tục gỡ phần người dùng
        }

        public static int Execute()
        {
            try { if (AmsiAdmin.IsInstalled()) AmsiAdmin.Manage("uninstall"); } catch (Exception) { }
            try { if (ServiceHost.IsInstalled()) ServiceHost.Manage("uninstall"); } catch (Exception) { }
            try { if (WebGuard.IsApplied()) WebGuard.Execute(new[] { "clear" }); } catch (Exception) { }
            try { if (SecurityCenter.IsRegistered()) SecurityCenter.Manage("unregister"); } catch (Exception) { }
            return 0;
        }
    }
}
