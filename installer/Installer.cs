using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("Cài đặt justAV")]

namespace JustAVSetup
{
    // Installer mot tep: bung 3 tep ra thu muc tam roi chay "justAV.exe /install".
    static class Setup
    {
        [STAThread]
        static int Main(string[] args)
        {
            try
            {
                string tmp = Path.Combine(Path.GetTempPath(), "JustAVSetup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                Directory.CreateDirectory(tmp);
                var asm = Assembly.GetExecutingAssembly();
                foreach (string name in new[] { "justAV.exe", "hashes.db", "sources.txt" })
                    using (var s = asm.GetManifestResourceStream(name))
                    using (var o = File.Create(Path.Combine(tmp, name)))
                        s.CopyTo(o);
                string extra = string.Join(" ", args); // cho phep /quiet /key:...
                var psi = new ProcessStartInfo(Path.Combine(tmp, "justAV.exe"), ("/install " + extra).Trim()) { UseShellExecute = false };
                var p = Process.Start(psi);
                p.WaitForExit();
                return p.ExitCode;
            }
            catch (Exception ex)
            {
                MessageBox.Show("Không cài được justAV: " + ex.Message, "justAV", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }
}
