using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;

namespace JustAV
{
    /// <summary>
    /// Bộ luật nhúng trong exe (src\rules.txt, được build.cmd mã hóa base64). Mã hóa để phần mềm diệt virus khác
    /// không nhầm chính các mẫu nhận diện là mã độc; không nhằm giấu nội dung, bản gốc nằm công khai trong mã nguồn.
    /// </summary>
    public static class RuleFile
    {
        static string text;

        static string Text
        {
            get
            {
                if (text != null) return text;
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("rules.b64"))
                using (var r = new StreamReader(s)) return text = Encoding.UTF8.GetString(Convert.FromBase64String(r.ReadToEnd()));
            }
        }

        /// <summary>Các dòng luật thuộc những loại đã cho, tách thành 4 cột: loại, điểm, tên, mẫu.</summary>
        public static IEnumerable<string[]> Lines(params string[] kinds)
        {
            return Text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#')
                .Select(l => l.Split(new[] { '|' }, 4)).Where(p => kinds.Contains(p[0]));
        }
    }
}
