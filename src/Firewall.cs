using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace JustAV
{
    /// <summary>Một rule của Tường lửa Windows (đọc qua COM HNetCfg.FwPolicy2, không cần quyền quản trị).</summary>
    public class FwRule
    {
        /// <summary>Ứng dụng Microsoft Store (mã gói); không thuộc định danh để tương thích firewall.txt cũ.</summary>
        public string Package = "";
        public string Name = "", Group = "", App = "", Service = "", Protocol = "", LocalPorts = "", RemotePorts = "", RemoteAddresses = "", Profiles = "";
        public bool Inbound, Allow, Enabled;

        public string DirText { get { return Inbound ? L.T("Vào", "In") : L.T("Ra", "Out"); } }
        public string ActionText { get { return Allow ? L.T("Cho phép", "Allow") : L.T("Chặn", "Block"); } }
        public string Target { get { return App != "" ? App : Service != "" ? L.T("Dịch vụ ", "Service ") + Service : Package != "" ? L.T("Ứng dụng Microsoft Store", "Microsoft Store app") : L.T("Mọi chương trình", "Any program"); } }
        public string Ports
        {
            get
            {
                string p = Inbound ? LocalPorts : RemotePorts;
                return Protocol + (p == "" || p == "*" ? "" : " " + p);
            }
        }

        public string ToLine()
        {
            return string.Join("\t", new[] { Inbound ? "1" : "0", Allow ? "1" : "0", Enabled ? "1" : "0", Name, Group, App, Service,
                Protocol, LocalPorts, RemotePorts, RemoteAddresses, Profiles, Package }.Select(FirewallWatch.Esc));
        }

        public static FwRule FromLine(string l)
        {
            string[] p = l.Split('\t');
            if (p.Length < 12) return null;
            p = p.Select(FirewallWatch.Unesc).ToArray();
            return new FwRule { Inbound = p[0] == "1", Allow = p[1] == "1", Enabled = p[2] == "1", Name = p[3], Group = p[4], App = p[5], Service = p[6],
                Protocol = p[7], LocalPorts = p[8], RemotePorts = p[9], RemoteAddresses = p[10], Profiles = p[11], Package = p.Length > 12 ? p[12] : "" };
        }

        public bool MadeByJustAV { get { return Group == FirewallAdmin.Group; } }

        /// <summary>Định danh rule, không tính trạng thái bật/tắt, để nhận ra rule bị bật/tắt thay vì thêm/xóa.</summary>
        public string Key
        {
            get { return string.Join("\u001f", new[] { Inbound ? "in" : "out", Allow ? "allow" : "block", Name, Group, App, Service, Protocol, LocalPorts, RemotePorts, RemoteAddresses, Profiles }); }
        }

        /// <summary>Rule cho phép kết nối VÀO cho chương trình nằm trong thư mục người dùng/Temp, hoặc mở mọi cổng cho mọi chương trình.</summary>
        public bool Risky
        {
            get
            {
                if (!Inbound || !Allow || !Enabled) return false;
                if (App == "" && Service == "" && Package == "" && (LocalPorts == "" || LocalPorts == "*") && (RemoteAddresses == "" || RemoteAddresses == "*")) return true;
                string a = App.ToLowerInvariant();
                return a.Contains(@"\users\") || a.Contains(@"\temp\") || a.Contains(@"\appdata\") || a.Contains(@"\downloads\") || a.Contains(@"\programdata\");
            }
        }
    }

    public class FwChange
    {
        public DateTime When;
        public string Kind; // Thêm, Xóa, Bật, Tắt, Tường lửa
        public FwRule Rule;
        public string Text;
        public bool Important;
    }

    /// <summary>
    /// Đọc toàn bộ rule tường lửa định kỳ, so với lần trước (lưu ở firewall.txt) và báo rule mới/bị xóa/bị bật tắt,
    /// cũng như khi tường lửa của một hồ sơ mạng bị tắt.
    /// </summary>
    public class FirewallWatch : IDisposable
    {
        static readonly string[] ProfileNames = { "Domain", "Private", "Public" };
        readonly Core core;
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        readonly List<FwChange> recent = new List<FwChange>();
        public int IntervalMs = 60000;
        public volatile List<FwRule> Rules = new List<FwRule>();
        public volatile bool[] ProfileOn = new bool[0];
        volatile string status;
        /// <summary>Chưa có trạng thái thì hiện câu mặc định theo ngôn ngữ đang chọn.</summary>
        public string Status { get { return status ?? L.T("Chưa đọc tường lửa", "Firewall not read yet"); } set { status = value; } }
        /// <summary>Tăng mỗi lần đọc xong, để giao diện biết khi nào cần vẽ lại.</summary>
        public volatile int Version;
        public event Action<List<FwChange>> Changed;
        /// <summary>Thay được trong kiểm thử.</summary>
        public Func<List<FwRule>> ReadRules = ReadFromWindows;
        public Func<bool[]> ReadProfiles = ReadProfilesFromWindows;

        public FirewallWatch(Core c) { core = c; }
        string StateFile { get { return Path.Combine(core.DataDir, "firewall.txt"); } }

        public List<FwChange> Recent { get { lock (recent) return recent.ToList(); } }

        public void Start() { new Thread(Loop) { IsBackground = true, Name = "firewall" }.Start(); }
        public void Now() { wake.Set(); }

        void Loop()
        {
            if (stop.WaitOne(3000)) return;
            while (true)
            {
                try { RunOnce(); }
                catch (Exception ex) { Status = L.T("Không đọc được tường lửa: ", "Could not read the firewall: ") + ex.Message; } // luồng nền không được chết
                if (WaitHandle.WaitAny(new WaitHandle[] { stop, wake }, IntervalMs) == 0) return;
            }
        }

        readonly object runLock = new object();

        /// <param name="own">true: thay đổi do người dùng vừa làm trong justAV – chỉ ghi nhật ký, không cảnh báo.</param>
        public void RunOnce(bool own = false)
        {
            lock (runLock) RunLocked(own);
        }

        void RunLocked(bool own)
        {
            var rules = ReadRules();
            var prof = ReadProfiles();
            var changes = new List<FwChange>();
            bool first = !File.Exists(StateFile);
            if (!first)
            {
                var old = Load();
                Diff(old.Item1, rules, changes);
                for (int i = 0; i < prof.Length && i < old.Item2.Length; i++)
                    if (prof[i] != old.Item2[i])
                        changes.Add(new FwChange { Kind = L.T("Tường lửa", "Firewall"), Important = !prof[i],
                            Text = L.T("Tường lửa hồ sơ ", "Firewall profile ") + ProfileNames[i] + (prof[i] ? L.T(" đã được BẬT", " was turned ON") : L.T(" đã bị TẮT", " was turned OFF")) });
            }
            Save(rules, prof);
            Rules = rules; ProfileOn = prof;
            int inA = rules.Count(r => r.Inbound && r.Allow && r.Enabled), outB = rules.Count(r => !r.Inbound && !r.Allow && r.Enabled);
            Status = rules.Count.ToString("N0") + " rule (" + rules.Count(r => r.Enabled).ToString("N0") + L.T(" đang bật: ", " enabled: ") + inA + L.T(" cho phép vào, ", " allow in, ") + outB + L.T(" chặn ra)   •   đọc lúc ", " block out)   •   read at ") + DateTime.Now.ToString("HH:mm:ss");
            if (first) core.Log(L.T("Tường lửa", "Firewall"), L.T("Bắt đầu giám sát ", "Started monitoring ") + rules.Count.ToString("N0") + L.T(" rule tường lửa", " firewall rules"));
            if (changes.Count > 0)
            {
                foreach (var c in changes)
                {
                    c.When = DateTime.Now;
                    if (own) { c.Important = false; c.Text += L.T(" (bạn thực hiện trong justAV)", " (done by you in justAV)"); }
                    core.Log(L.T("Tường lửa", "Firewall"), c.Text);
                }
                lock (recent) { recent.InsertRange(0, changes); if (recent.Count > 300) recent.RemoveRange(300, recent.Count - 300); }
                var h = Changed; if (h != null && !own) h(changes);
            }
            Version++;
        }

        static void Diff(List<FwRule> before, List<FwRule> after, List<FwChange> changes)
        {
            // Nhiều rule có thể trùng định danh: so theo số lượng.
            var was = before.GroupBy(r => r.Key).ToDictionary(g => g.Key, g => g.ToList());
            var now = after.GroupBy(r => r.Key).ToDictionary(g => g.Key, g => g.ToList());
            foreach (var g in now)
            {
                List<FwRule> o; was.TryGetValue(g.Key, out o);
                int oldCount = o == null ? 0 : o.Count;
                foreach (var r in g.Value.Skip(oldCount)) changes.Add(Describe("Thêm", r));
                if (o == null) continue;
                int on = g.Value.Count(r => r.Enabled), wasOn = o.Count(r => r.Enabled), common = Math.Min(oldCount, g.Value.Count);
                if (g.Value.Count == oldCount && on != wasOn) changes.Add(Describe(on > wasOn ? "Bật" : "Tắt", g.Value[0]));
                if (common < oldCount) foreach (var r in o.Skip(g.Value.Count)) changes.Add(Describe("Xóa", r));
            }
            foreach (var g in was) if (!now.ContainsKey(g.Key)) foreach (var r in g.Value) changes.Add(Describe("Xóa", r));
        }

        static FwChange Describe(string kind, FwRule r)
        {
            string verb = kind == "Thêm" ? L.T("Thêm rule", "Added rule") : kind == "Xóa" ? L.T("Xóa rule", "Deleted rule") : kind == "Bật" ? L.T("Bật rule", "Enabled rule") : L.T("Tắt rule", "Disabled rule");
            return new FwChange
            {
                Kind = kind, Rule = r,
                Important = (kind == "Thêm" || kind == "Bật") && r.Risky,
                Text = verb + " " + r.ActionText.ToLowerInvariant() + " " + r.DirText.ToLowerInvariant() + ": \"" + r.Name + "\" – " + r.Target + " – " + r.Ports
            };
        }

        // ---------- Lưu trạng thái lần trước ----------
        internal static string Esc(string s) { return s.Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\r", "").Replace("\n", "\\n"); }
        internal static string Unesc(string s)
        {
            var b = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
                if (s[i] == '\\' && i + 1 < s.Length) { char c = s[++i]; b.Append(c == 't' ? '\t' : c == 'n' ? '\n' : c); }
                else b.Append(s[i]);
            return b.ToString();
        }

        void Save(List<FwRule> rules, bool[] prof)
        {
            var lines = new List<string> { "#profiles\t" + string.Join("", prof.Select(p => p ? "1" : "0")) };
            foreach (var r in rules) lines.Add(r.ToLine());
            string tmp = StateFile + ".tmp";
            File.WriteAllLines(tmp, lines, Encoding.UTF8);
            if (File.Exists(StateFile)) File.Replace(tmp, StateFile, null); else File.Move(tmp, StateFile);
        }

        Tuple<List<FwRule>, bool[]> Load()
        {
            var rules = new List<FwRule>(); bool[] prof = new bool[0];
            foreach (string l in File.ReadAllLines(StateFile, Encoding.UTF8))
            {
                string[] p = l.Split('\t');
                if (p[0] == "#profiles") { prof = p.Length > 1 ? p[1].Select(c => c == '1').ToArray() : prof; continue; }
                var r = FwRule.FromLine(l);
                if (r != null) rules.Add(r);
            }
            return Tuple.Create(rules, prof);
        }

        // ---------- Đọc từ Windows ----------
        [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)] static extern int SHLoadIndirectString(string src, StringBuilder outBuf, int cap, IntPtr reserved);
        static string Resolve(string s)
        {
            if (string.IsNullOrEmpty(s) || s[0] != '@') return s ?? "";
            var b = new StringBuilder(1024);
            return SHLoadIndirectString(s, b, b.Capacity, IntPtr.Zero) == 0 ? b.ToString() : s;
        }
        static string S(object o) { return o == null ? "" : o.ToString(); }

        static string ProtocolName(int p)
        {
            switch (p) { case 6: return "TCP"; case 17: return "UDP"; case 1: return "ICMPv4"; case 58: return "ICMPv6"; case 256: return L.T("Mọi giao thức", "Any protocol"); default: return L.T("Giao thức ", "Protocol ") + p; }
        }

        static string ProfileText(int p)
        {
            if ((p & 7) == 7) return L.T("Tất cả", "All");
            var l = new List<string>();
            for (int i = 0; i < 3; i++) if ((p & (1 << i)) != 0) l.Add(ProfileNames[i]);
            return string.Join(", ", l);
        }

        internal static object Policy() { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)); }

        internal static FwRule FromCom(dynamic r)
        {
            return new FwRule
            {
                Name = Resolve(S(r.Name)), Group = Resolve(S(r.Grouping)), App = S(r.ApplicationName), Service = S(r.serviceName),
                Protocol = ProtocolName((int)r.Protocol), LocalPorts = S(r.LocalPorts), RemotePorts = S(r.RemotePorts),
                RemoteAddresses = S(r.RemoteAddresses), Profiles = ProfileText((int)r.Profiles),
                Inbound = (int)r.Direction == 1, Allow = (int)r.Action == 1, Enabled = (bool)r.Enabled, Package = PackageOf(r)
            };
        }

        static string PackageOf(dynamic r)
        {
            try { return S(r.LocalAppPackageId); } // INetFwRule3, Windows 8 trở lên
            catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { return ""; }
            catch (COMException) { return ""; }
        }

        public static List<FwRule> ReadFromWindows()
        {
            var list = new List<FwRule>();
            object policy = Policy();
            try
            {
                dynamic rules = ((dynamic)policy).Rules;
                foreach (dynamic r in rules)
                {
                    try { list.Add(FromCom(r)); }
                    finally { Marshal.ReleaseComObject(r); }
                }
                Marshal.ReleaseComObject(rules);
            }
            finally { Marshal.ReleaseComObject(policy); }
            return list;
        }

        public static bool[] ReadProfilesFromWindows()
        {
            object policy = Policy();
            try
            {
                return new[] { 1, 2, 4 }.Select(p => (bool)policy.GetType().InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy, new object[] { p })).ToArray();
            }
            finally { Marshal.ReleaseComObject(policy); }
        }

        public static string ProfileSummary(bool[] on)
        {
            if (on.Length == 0) return L.T("đang đọc…", "reading…");
            return string.Join("   ", on.Select((b, i) => ProfileNames[i] + ": " + (b ? L.T("bật", "on") : L.T("TẮT", "OFF"))));
        }

        public void Dispose() { stop.Set(); }
    }
}
