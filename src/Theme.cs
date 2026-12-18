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

        /// <summary>Biểu tượng ếch bắt ruồi nhúng trong exe (src\justAV.ico). small: cỡ khay hệ thống.</summary>
        public static Icon AppIcon(bool small)
        {
            using (var st = typeof(Theme).Assembly.GetManifestResourceStream("justAV.ico"))
                return small ? new Icon(st, SystemInformation.SmallIconSize) : new Icon(st);
        }
    }
}
