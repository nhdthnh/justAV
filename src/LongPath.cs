using System;
using System.Runtime.Versioning;

// Bật cách xử lý đường dẫn mới của .NET (cho phép tiền tố \\?\).
[assembly: TargetFramework(".NETFramework,Version=v4.8")]

namespace JustAV
{
    /// <summary>Đường dẫn dài hơn 260 ký tự: mã độc có thể lợi dụng để trốn quét.</summary>
    static class Lp
    {
        public static string X(string p)
        {
            if (p.Length < 240 || p.StartsWith(@"\\?\")) return p;
            return p.StartsWith(@"\\") ? @"\\?\UNC\" + p.Substring(2) : @"\\?\" + p;
        }
        public static string Strip(string p)
        {
            if (p.StartsWith(@"\\?\UNC\")) return @"\\" + p.Substring(8);
            return p.StartsWith(@"\\?\") ? p.Substring(4) : p;
        }
    }
}
