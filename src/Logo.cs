using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

namespace JustAV
{
    /// <summary>
    /// Biểu tượng justAV: con ếch thè lưỡi bắt ruồi ("diệt bug"). Vẽ bằng code để dựng lại được tệp src\justAV.ico
    /// (tools\make-icon.cmd). Ứng dụng dùng tệp .ico đã nhúng, không vẽ lúc chạy.
    /// </summary>
    public static class Logo
    {
        public static readonly int[] Sizes = { 16, 20, 24, 32, 40, 48, 64, 128, 256 };

        static readonly Color Skin = Color.FromArgb(76, 175, 80), SkinDark = Color.FromArgb(46, 125, 50), Belly = Color.FromArgb(197, 225, 165),
            Outline = Color.FromArgb(27, 67, 32), Tongue = Color.FromArgb(236, 72, 120), Fly = Color.FromArgb(33, 33, 33), Wing = Color.FromArgb(190, 179, 229, 252);

        /// <summary>Vẽ trên lưới 256×256 rồi co theo kích thước.</summary>
        public static void Draw(Graphics g, int size)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.ScaleTransform(size / 256f, size / 256f);
            bool tiny = size <= 24; // nét dày hơn để còn nhìn ra ở 16 px
            float line = tiny ? 16 : 7;

            using (var outline = new Pen(Outline, line) { LineJoin = LineJoin.Round })
            {
                // Thân và đầu
                using (var b = new SolidBrush(SkinDark)) g.FillEllipse(b, 18, 128, 176, 118);
                g.DrawEllipse(outline, 18, 128, 176, 118);
                using (var b = new SolidBrush(Belly)) g.FillEllipse(b, 58, 170, 96, 70);
                using (var b = new SolidBrush(Skin)) g.FillEllipse(b, 22, 82, 168, 120);
                g.DrawEllipse(outline, 22, 82, 168, 120);

                // Mắt lồi, nhìn về phía con ruồi
                foreach (float cx in new[] { 62f, 146f })
                {
                    using (var b = new SolidBrush(Skin)) g.FillEllipse(b, cx - 34, 46, 68, 68);
                    g.DrawEllipse(outline, cx - 34, 46, 68, 68);
                    g.FillEllipse(Brushes.White, cx - 23, 57, 46, 46);
                    g.FillEllipse(Brushes.Black, cx - 6, 62, tiny ? 26 : 22, tiny ? 26 : 22);
                    if (!tiny) g.FillEllipse(Brushes.White, cx + 2, 66, 7, 7);
                }

                // Miệng mở
                using (var mouth = new GraphicsPath())
                {
                    mouth.AddBezier(52, 146, 90, 178, 140, 176, 168, 140);
                    mouth.AddBezier(168, 140, 130, 158, 90, 160, 52, 146);
                    using (var b = new SolidBrush(Color.FromArgb(120, 20, 40))) g.FillPath(b, mouth);
                    g.DrawPath(outline, mouth);
                }
            }

            // Lưỡi bắn ra tới con ruồi
            using (var t = new Pen(Tongue, tiny ? 22 : 15) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                g.DrawBezier(t, 150, 150, 196, 150, 214, 110, 212, 64);
            using (var b = new SolidBrush(Tongue)) g.FillEllipse(b, 196, 50, 32, 30);

            // Con ruồi dính ở đầu lưỡi
            using (var wing = new SolidBrush(Wing))
            using (var wingPen = new Pen(Color.FromArgb(120, 144, 156), tiny ? 6 : 4))
            {
                g.FillEllipse(wing, 182, 6, 38, 50); g.DrawEllipse(wingPen, 182, 6, 38, 50);
                g.FillEllipse(wing, 214, 2, 38, 50); g.DrawEllipse(wingPen, 214, 2, 38, 50);
            }
            using (var b = new SolidBrush(Fly)) g.FillEllipse(b, 196, 30, 48, 36);
            using (var leg = new Pen(Fly, tiny ? 7 : 5))
            {
                g.DrawLine(leg, 206, 62, 198, 76);
                g.DrawLine(leg, 232, 62, 240, 76);
            }
            if (!tiny)
            {
                g.FillEllipse(Brushes.DarkRed, 228, 36, 12, 12);
                using (var swish = new Pen(Color.FromArgb(150, 120, 144, 156), 4) { DashStyle = DashStyle.Dash })
                {
                    g.DrawArc(swish, 240, 60, 14, 30, -60, 120);
                }
            }
            g.ResetTransform();
        }

        public static Bitmap Render(int size)
        {
            var b = new Bitmap(size, size, PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(b)) { g.Clear(Color.Transparent); Draw(g, size); }
            return b;
        }

        /// <summary>Ghi tệp .ico gồm nhiều kích thước, mỗi ảnh lưu dạng PNG (Windows Vista trở lên đọc được).</summary>
        public static void WriteIco(string path)
        {
            var images = new List<byte[]>();
            foreach (int s in Sizes)
                using (var bmp = Render(s))
                using (var ms = new MemoryStream()) { bmp.Save(ms, ImageFormat.Png); images.Add(ms.ToArray()); }
            using (var w = new BinaryWriter(File.Create(path)))
            {
                w.Write((short)0); w.Write((short)1); w.Write((short)Sizes.Length);
                int offset = 6 + 16 * Sizes.Length;
                for (int i = 0; i < Sizes.Length; i++)
                {
                    w.Write((byte)(Sizes[i] >= 256 ? 0 : Sizes[i])); w.Write((byte)(Sizes[i] >= 256 ? 0 : Sizes[i]));
                    w.Write((byte)0); w.Write((byte)0); w.Write((short)1); w.Write((short)32);
                    w.Write(images[i].Length); w.Write(offset);
                    offset += images[i].Length;
                }
                foreach (var img in images) w.Write(img);
            }
        }
    }
}
