using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace JustAV
{
    /// <summary>
    /// Thay đổi Tường lửa Windows. justAV chạy không có quyền quản trị, nên mỗi thao tác được ghi ra một tệp lệnh
    /// rồi chạy "justAV.exe /fw tệp" với quyền quản trị (Windows hỏi UAC). Rule do justAV tạo có nhóm "justAV".
    /// </summary>
    public static class FirewallAdmin
    {
        public const string Group = "justAV";
        const int AllProfiles = 0x7FFFFFFF;

        /// <summary>Người dùng bấm "Không" ở hộp thoại UAC.</summary>
        public class CancelledException : Exception { public CancelledException() : base(L.T("Bạn đã hủy, chưa thay đổi gì.", "You cancelled; nothing was changed.")) { } }

        // ---------- Phía giao diện (không có quyền quản trị) ----------
        public static void SetFirewall(bool on) { Run(new[] { "power", on ? "1" : "0" }); }

        public static void SetEnabled(IEnumerable<FwRule> rules, bool on)
        {
            Run(new[] { "enable", on ? "1" : "0" }.Concat(rules.Select(r => r.ToLine())).ToArray());
        }

        public static void Delete(IEnumerable<FwRule> rules) { Run(new[] { "delete" }.Concat(rules.Select(r => r.ToLine())).ToArray()); }

        /// <param name="protocol">"TCP", "UDP" hoặc "" (mọi giao thức).</param>
        /// <param name="port">Số cổng/dải cổng; "" nếu áp cho cả chương trình.</param>
        public static void Add(string name, bool inbound, bool allow, string app, string protocol, string port)
        {
            Run(new[] { "add", name, inbound ? "1" : "0", allow ? "1" : "0", app ?? "", protocol ?? "", port ?? "" });
        }

        /// <summary>Thêm nhiều rule trong một lần hỏi UAC: mỗi phần tử là một bộ tham số như <see cref="Add"/>.</summary>
        public static void AddMany(IEnumerable<string[]> rules)
        {
            var lines = new List<string> { "addmany" };
            foreach (var r in rules) lines.Add(string.Join("\t", r.Select(FirewallWatch.Esc)));
            Run(lines.ToArray());
        }

        static void Run(string[] lines)
        {
            string file = Path.Combine(Path.GetTempPath(), "justAV-fw-" + Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllLines(file, lines, Encoding.UTF8);
            try
            {
                Process p;
                try
                {
                    p = Process.Start(new ProcessStartInfo(Application.ExecutablePath, "/fw \"" + file + "\"") { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
                }
                catch (Win32Exception ex) { if (ex.NativeErrorCode == 1223) throw new CancelledException(); throw; }
                using (p)
                {
                    if (!p.WaitForExit(120000)) throw new IOException(L.T("Thay đổi tường lửa không phản hồi.", "The firewall change did not respond."));
                    if (p.ExitCode != 0)
                    {
                        string err = File.Exists(file + ".err") ? File.ReadAllText(file + ".err", Encoding.UTF8) : L.T("mã lỗi ", "error code ") + p.ExitCode;
                        throw new IOException(err);
                    }
                }
            }
            finally
            {
                try { File.Delete(file); File.Delete(file + ".err"); } catch (IOException) { }
            }
        }

        // ---------- Phía quản trị: "justAV.exe /fw tệp" ----------
        public static int Execute(string file)
        {
            try
            {
                string[] l = File.ReadAllLines(file, Encoding.UTF8);
                object policy = FirewallWatch.Policy();
                try
                {
                    switch (l[0])
                    {
                        case "power":
                            foreach (int prof in new[] { 1, 2, 4 })
                                policy.GetType().InvokeMember("FirewallEnabled", BindingFlags.SetProperty, null, policy, new object[] { prof, l[1] == "1" });
                            break;
                        case "add":
                            AddRule(policy, l.Skip(1).ToArray());
                            break;
                        case "addmany":
                            foreach (string row in l.Skip(1).Where(x => x != "")) AddRule(policy, row.Split('\t').Select(FirewallWatch.Unesc).ToArray());
                            break;
                        case "enable":
                            foreach (string row in l.Skip(2).Where(x => x != "")) Change(policy, FwRule.FromLine(row), false, l[1] == "1");
                            break;
                        case "delete":
                            foreach (string row in l.Skip(1).Where(x => x != "")) Change(policy, FwRule.FromLine(row), true, false);
                            break;
                        default: throw new InvalidDataException(L.T("Lệnh không hợp lệ.", "Invalid command."));
                    }
                }
                finally { Marshal.ReleaseComObject(policy); }
                return 0;
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(file + ".err", ex.GetBaseException().Message, Encoding.UTF8); } catch (IOException) { }
                return 1;
            }
        }

        // a: tên, vào(1/0), cho phép(1/0), chương trình, giao thức, cổng
        static void AddRule(object policy, string[] a)
        {
            if (a.Length < 6) throw new InvalidDataException(L.T("Thiếu thông tin rule.", "Missing rule information."));
            bool inbound = a[1] == "1";
            dynamic r = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true));
            try
            {
                r.Name = a[0];
                r.Description = L.T("Tạo bởi justAV ", "Created by justAV ") + DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                r.Grouping = Group;
                if (a[3] != "") r.ApplicationName = a[3];
                r.Protocol = a[4] == "TCP" ? 6 : a[4] == "UDP" ? 17 : 256;
                if (a[5] != "") { if (inbound) r.LocalPorts = a[5]; else r.RemotePorts = a[5]; }
                r.Direction = inbound ? 1 : 2;
                r.Action = a[2] == "1" ? 1 : 0;
                r.Profiles = AllProfiles;
                r.Enabled = true;
                dynamic rules = ((dynamic)policy).Rules;
                rules.Add(r);
                Marshal.ReleaseComObject(rules);
            }
            finally { Marshal.ReleaseComObject(r); }
        }

        /// <summary>Tìm đúng rule theo định danh (tên có thể trùng nhau) rồi bật/tắt hoặc xóa.</summary>
        static void Change(object policy, FwRule target, bool delete, bool enable)
        {
            if (target == null) throw new InvalidDataException(L.T("Rule không hợp lệ.", "Invalid rule."));
            dynamic rules = ((dynamic)policy).Rules;
            try
            {
                int sameName = 0; dynamic found = null;
                foreach (dynamic r in rules)
                {
                    var f = FirewallWatch.FromCom(r);
                    if (f.Name == target.Name) sameName++;
                    if (found == null && f.Key == target.Key) found = r; else Marshal.ReleaseComObject(r);
                }
                if (found == null) throw new InvalidDataException(L.T("Không tìm thấy rule \"", "Rule not found: \"") + target.Name + L.T("\" (có thể đã bị thay đổi). Hãy bấm Làm mới.", "\" (it may have changed). Click Refresh."));
                try
                {
                    if (!delete) { found.Enabled = enable; return; }
                    // Rules.Remove xóa theo tên: đổi sang tên duy nhất trước để không xóa nhầm rule trùng tên.
                    string name = found.Name;
                    if (sameName > 1) { name = "justAV-delete-" + Guid.NewGuid().ToString("N"); found.Name = name; }
                    rules.Remove(name);
                }
                finally { Marshal.ReleaseComObject(found); }
            }
            finally { Marshal.ReleaseComObject(rules); }
        }
    }
}
