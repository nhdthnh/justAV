using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

[assembly: AssemblyTitle("justAV AMSI Provider")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace JustAV.Amsi
{
    [ComVisible(true), Guid("b2cabfe3-fe04-42b1-a5df-08d483d4d125"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAntimalwareProvider
    {
        [PreserveSig] int Scan(IAmsiStream stream, out int result);
        void CloseSession(ulong session);
        [PreserveSig] int DisplayName(out IntPtr displayName);
    }

    [ComImport, Guid("3e47f2e5-81d4-4d3b-897f-545096770373"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAmsiStream
    {
        [PreserveSig] int GetAttribute(int attribute, uint dataSize, IntPtr data, out uint retData);
        [PreserveSig] int Read(ulong position, uint size, IntPtr buffer, out uint readSize);
    }

    /// <summary>
    /// AMSI provider cho justAV: được AMSI gọi ngay khi PowerShell/VBScript/JScript/mshta/Office chuẩn bị
    /// thực thi nội dung script. Quét bằng chính bộ luật SCRIPT/MACRO/PE nhúng trong DLL (không gọi lại AMSI
    /// để tránh đệ quy). Trả AMSI_RESULT_DETECTED (32768) khi tổng điểm >= 50.
    /// </summary>
    [ComVisible(true), Guid("8E4B2A11-7C3D-4F26-9B5A-1D6E8F0A2C47"), ClassInterface(ClassInterfaceType.None)]
    public class AmsiProvider : IAntimalwareProvider
    {
        const int ScoreThreshold = 50;
        class Rule { public string Kind; public int Score; public Regex[] Rx; public byte[][][] Bytes; }
        static readonly object InitLock = new object();
        static List<Rule> rules;

        static List<Rule> Rules
        {
            get
            {
                if (rules != null) return rules;
                lock (InitLock)
                {
                    if (rules != null) return rules;
                    var list = new List<Rule>();
                    try
                    {
                        using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("rules.b64"))
                        using (var r = new StreamReader(s))
                        {
                            foreach (string raw in Encoding.UTF8.GetString(Convert.FromBase64String(r.ReadToEnd())).Split('\n'))
                            {
                                string line = raw.Trim();
                                if (line.Length == 0 || line[0] == '#') continue;
                                string[] p = line.Split(new[] { '|' }, 4);
                                if (p.Length < 4) continue;
                                int score;
                                if (!int.TryParse(p[1], out score)) continue;
                                string[] pats = p[3].Split(new[] { "&&" }, StringSplitOptions.None);
                                var rule = new Rule { Kind = p[0], Score = score };
                                try
                                {
                                    if (rule.Kind == "SCRIPT" || rule.Kind == "MACRO")
                                        rule.Rx = pats.Select(x => new Regex(x, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))).ToArray();
                                    else if (rule.Kind == "PE")
                                        rule.Bytes = pats.Select(x =>
                                        {
                                            string v = x.StartsWith("b64:") ? Encoding.ASCII.GetString(Convert.FromBase64String(x.Substring(4))) : x;
                                            return new[] { Encoding.ASCII.GetBytes(v), Encoding.Unicode.GetBytes(v) };
                                        }).ToArray();
                                    else continue;
                                }
                                catch (Exception) { continue; }
                                list.Add(rule);
                            }
                        }
                    }
                    catch (Exception) { }
                    rules = list;
                    return rules;
                }
            }
        }

        static bool Has(byte[] data, byte[][][] pats)
        {
            foreach (byte[][] variants in pats)
            {
                bool any = false;
                foreach (byte[] pat in variants)
                {
                    int last = data.Length - pat.Length;
                    bool hit = false;
                    for (int i = 0; i <= last && !hit; i++)
                    {
                        if (data[i] != pat[0]) continue;
                        int j = 1;
                        while (j < pat.Length && data[i + j] == pat[j]) j++;
                        if (j == pat.Length) hit = true;
                    }
                    if (hit) { any = true; break; }
                }
                if (!any) return false;
            }
            return true;
        }

        /// <summary>Quét nội dung (kiểm thử được mà không cần COM): trả tổng điểm heuristic.</summary>
        public static int ScoreBytes(byte[] data)
        {
            if (data == null || data.Length == 0) return 0;
            int score = 0;
            string text = Encoding.UTF8.GetString(data), wide = Encoding.Unicode.GetString(data), latin = Encoding.GetEncoding(28591).GetString(data);
            foreach (var rule in Rules)
            {
                try
                {
                    if (rule.Kind == "PE") { if (Has(data, rule.Bytes)) score += rule.Score; }
                    else if (rule.Rx != null && rule.Rx.All(x => x.IsMatch(text) || x.IsMatch(wide) || x.IsMatch(latin))) score += rule.Score;
                }
                catch (RegexMatchTimeoutException) { }
            }
            return score;
        }

        public int Scan(IAmsiStream stream, out int result)
        {
            result = 0;
            if (stream == null) return unchecked((int)0x80070057);
            IntPtr sizeBuf = IntPtr.Zero, dataBuf = IntPtr.Zero;
            try
            {
                sizeBuf = Marshal.AllocHGlobal(8);
                uint ret;
                if (stream.GetAttribute(2, 8, sizeBuf, out ret) != 0) return 0; // AMSI_ATTRIBUTE_CONTENT_SIZE
                long size = Marshal.ReadInt64(sizeBuf);
                if (size <= 0) return 0;
                int len = (int)Math.Min(size, 16L * 1024 * 1024);
                dataBuf = Marshal.AllocHGlobal(len);
                int total = 0;
                while (total < len)
                {
                    uint got;
                    int hr = stream.Read((ulong)total, (uint)(len - total), (IntPtr)((long)dataBuf + total), out got);
                    if (hr != 0 || got == 0) break;
                    total += (int)got;
                }
                if (total <= 0) return 0;
                var data = new byte[total];
                Marshal.Copy(dataBuf, data, 0, total);
                if (ScoreBytes(data) >= ScoreThreshold) result = 32768; // AMSI_RESULT_DETECTED
                return 0;
            }
            catch (Exception) { return 0; } // không bao giờ làm hỏng tiến trình gọi AMSI
            finally
            {
                if (sizeBuf != IntPtr.Zero) Marshal.FreeHGlobal(sizeBuf);
                if (dataBuf != IntPtr.Zero) Marshal.FreeHGlobal(dataBuf);
            }
        }

        public void CloseSession(ulong session) { }

        public int DisplayName(out IntPtr displayName)
        {
            displayName = Marshal.StringToCoTaskMemUni("justAV");
            return 0;
        }
    }
}
