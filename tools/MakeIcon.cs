using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;

namespace JustAV
{
    // Dựng lại src\justAV.ico từ Logo.Draw. Tham số thứ hai (tùy chọn): thư mục ghi thêm ảnh PNG để xem thử.
    static class MakeIcon
    {
        static int Main(string[] args)
        {
            Logo.WriteIco(args[0]);
            if (args.Length > 1)
            {
                Directory.CreateDirectory(args[1]);
                using (var sheet = new Bitmap(16 + 24 + 32 + 48 + 64 + 256 + 70, 256))
                {
                    using (var g = Graphics.FromImage(sheet))
                    {
                        g.Clear(Color.White);
                        int x = 0;
                        foreach (int s in new[] { 256, 64, 48, 32, 24, 16 })
                            using (var b = Logo.Render(s)) { g.DrawImage(b, x, 0, s, s); x += s + 10; }
                    }
                    sheet.Save(Path.Combine(args[1], "preview.png"), ImageFormat.Png);
                }
            }
            return 0;
        }
    }
}
