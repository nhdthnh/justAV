using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace JustAV
{
    static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(245, 247, 250), Side = Color.FromArgb(22, 32, 46), Ink = Color.FromArgb(28, 37, 50),
            Muted = Color.FromArgb(95, 107, 124), Accent = Color.FromArgb(20, 108, 180), Good = Color.FromArgb(22, 128, 84),
            Warn = Color.FromArgb(178, 98, 0), Danger = Color.FromArgb(190, 40, 48);

        public static Button Btn(string t, bool primary, Action a)
        {
            var b = new Button { Text = t, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, MinimumSize = new Size(0, 36), Padding = new Padding(10, 2, 10, 2),
                Margin = new Padding(0, 0, 10, 0), FlatStyle = FlatStyle.Flat, BackColor = primary ? Accent : Color.White, ForeColor = primary ? Color.White : Ink };
            b.FlatAppearance.BorderColor = primary ? Accent : Color.FromArgb(200, 207, 217);
            b.EnabledChanged += (s, e) => b.BackColor = !b.Enabled ? Color.FromArgb(228, 232, 238) : primary ? Accent : Color.White;
            b.Click += (s, e) => a();
            return b;
        }

        public static Icon MakeIcon()
        {
            using (var b = new Bitmap(32, 32))
            {
                using (var g = Graphics.FromImage(b))
                using (var path = new GraphicsPath())
                using (var fill = new SolidBrush(Accent))
                using (var pen = new Pen(Color.White, 3.4f))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    path.AddLines(new[] { new PointF(16, 1), new PointF(29, 6), new PointF(29, 16) });
                    path.AddBezier(29, 16, 28, 24, 22, 29, 16, 31);
                    path.AddBezier(16, 31, 10, 29, 4, 24, 3, 16);
                    path.AddLine(3, 16, 3, 6);
                    path.CloseFigure();
                    g.FillPath(fill, path);
                    g.DrawLines(pen, new[] { new PointF(9, 16), new PointF(14, 21), new PointF(23, 11) });
                }
                return Icon.FromHandle(b.GetHicon());
            }
        }
    }
}
