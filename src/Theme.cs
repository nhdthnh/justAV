using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JustAV
{
    /// <summary>Bảng màu sáng/tối. Màu chữ (Ink, Muted, Link, Good, Warn, Danger) đổi theo chế độ, đều đạt tương phản ≥ 4.5:1 trên nền.
    /// Màu nền trạng thái (Accent, GoodBg, WarnBg, DangerBg, MutedBg) cố định vì luôn đi với chữ trắng.</summary>
    static class Theme
    {
        public const string Author = "Nhữ Đình Thành";

        sealed class Palette
        {
            public Color Bg, Surface, Field, Header, Border, Disabled, Side, SideHover, Ink, Muted, Link, Good, Warn, Danger;
        }

        static readonly Palette LightP = new Palette
        {
            Bg = Color.FromArgb(245, 247, 250), Surface = Color.FromArgb(255, 255, 255), Field = Color.FromArgb(255, 255, 255), Header = Color.FromArgb(236, 240, 245),
            Border = Color.FromArgb(200, 207, 217), Disabled = Color.FromArgb(228, 232, 238), Side = Color.FromArgb(22, 32, 46), SideHover = Color.FromArgb(40, 54, 74),
            Ink = Color.FromArgb(28, 37, 50), Muted = Color.FromArgb(88, 99, 116), Link = Color.FromArgb(20, 108, 180),
            Good = Color.FromArgb(22, 128, 84), Warn = Color.FromArgb(166, 90, 0), Danger = Color.FromArgb(190, 40, 48)
        };
        static readonly Palette DarkP = new Palette
        {
            Bg = Color.FromArgb(17, 21, 28), Surface = Color.FromArgb(29, 35, 45), Field = Color.FromArgb(24, 29, 38), Header = Color.FromArgb(36, 43, 55),
            Border = Color.FromArgb(62, 72, 88), Disabled = Color.FromArgb(42, 48, 58), Side = Color.FromArgb(11, 15, 21), SideHover = Color.FromArgb(32, 42, 57),
            Ink = Color.FromArgb(228, 233, 240), Muted = Color.FromArgb(156, 166, 182), Link = Color.FromArgb(110, 172, 238),
            Good = Color.FromArgb(84, 204, 142), Warn = Color.FromArgb(240, 172, 72), Danger = Color.FromArgb(248, 117, 122)
        };
        static Palette P = LightP;

        public static bool Dark { get { return P == DarkP; } }
        public static Color Bg { get { return P.Bg; } }
        public static Color Surface { get { return P.Surface; } }
        public static Color Field { get { return P.Field; } }
        public static Color Border { get { return P.Border; } }
        public static Color Side { get { return P.Side; } }
        public static Color SideHover { get { return P.SideHover; } }
        public static Color Ink { get { return P.Ink; } }
        public static Color Muted { get { return P.Muted; } }
        public static Color Link { get { return P.Link; } }
        public static Color Good { get { return P.Good; } }
        public static Color Warn { get { return P.Warn; } }
        public static Color Danger { get { return P.Danger; } }

        public static readonly Color Accent = Color.FromArgb(20, 108, 180), GoodBg = Color.FromArgb(22, 128, 84), WarnBg = Color.FromArgb(166, 90, 0),
            DangerBg = Color.FromArgb(190, 40, 48), MutedBg = Color.FromArgb(88, 99, 116);

        const string PrimaryTag = "theme:primary", SecondaryTag = "theme:secondary", NavTag = "theme:nav";

        /// <summary>Đọc lựa chọn đã lưu ("1" tối, "0" sáng, "" theo Windows).</summary>
        public static void Init(string saved) { P = saved == "1" ? DarkP : saved == "0" ? LightP : (SystemDark() ? DarkP : LightP); }

        public static bool SystemDark()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                { var v = k == null ? null : k.GetValue("AppsUseLightTheme"); return v is int && (int)v == 0; }
            }
            catch (Exception) { return false; }
        }

        /// <summary>Báo sau khi đổi chế độ (để cập nhật chữ trên nút chuyển).</summary>
        public static event Action Changed;

        /// <summary>Đổi chế độ rồi tô lại mọi cửa sổ đang mở.</summary>
        public static void Set(bool dark)
        {
            var from = P;
            P = dark ? DarkP : LightP;
            if (from == P) return;
            foreach (Form f in Application.OpenForms) Recolor(f, from);
            if (Changed != null) Changed();
        }

        public static Button Btn(string t, bool primary, Action a)
        {
            var b = new Button { Text = t, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, MinimumSize = new Size(0, 36), Padding = new Padding(10, 2, 10, 2),
                Margin = new Padding(0, 0, 10, 0), FlatStyle = FlatStyle.Flat, Tag = primary ? PrimaryTag : SecondaryTag };
            StyleButton(b);
            b.EnabledChanged += (s, e) => StyleButton(b);
            b.Click += (s, e) => a();
            return b;
        }

        static void StyleButton(Button b)
        {
            bool primary = (string)b.Tag == PrimaryTag;
            b.BackColor = !b.Enabled ? P.Disabled : primary ? Accent : P.Surface;
            b.ForeColor = primary ? Color.White : P.Ink;
            b.FlatAppearance.BorderColor = primary ? Accent : P.Border;
            b.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(16, 92, 156) : P.Header;
        }

        /// <summary>Nút điều hướng ở thanh bên.</summary>
        public static Button NavBtn(string t)
        {
            var b = new Button { Text = t, Dock = DockStyle.Top, Height = 46, FlatStyle = FlatStyle.Flat, ForeColor = Color.White, Tag = NavTag,
                TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(18, 0, 0, 0), BackColor = P.Side };
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = P.SideHover;
            return b;
        }

        /// <summary>Gọi một lần cho mỗi cửa sổ sau khi dựng xong: tô màu, thanh tiêu đề tối, tiêu đề cột ListView.</summary>
        public static void Apply(Form f)
        {
            f.HandleCreated += (s, e) => TitleBar(f);
            if (f.IsHandleCreated) TitleBar(f);
            Hook(f);
            Recolor(f, null);
        }

        static void Hook(Control c)
        {
            var l = c as ListView;
            if (l != null)
            {
                l.OwnerDraw = true;
                l.DrawItem += (s, e) => e.DrawDefault = true;
                l.DrawSubItem += (s, e) => e.DrawDefault = true;
                l.DrawColumnHeader += DrawHeader;
                l.HandleCreated += (s, e) => ListTheme(l);
                if (l.IsHandleCreated) ListTheme(l);
                typeof(Control).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(l, true, null);
            }
            var cb = c as ComboBox;
            if (cb != null) { cb.HandleCreated += (s, e) => ComboTheme(cb); if (cb.IsHandleCreated) ComboTheme(cb); }
            c.ControlAdded += (s, e) => { Hook(e.Control); Recolor(e.Control, null); };
            foreach (Control k in c.Controls) Hook(k);
        }

        static void DrawHeader(object sender, DrawListViewColumnHeaderEventArgs e)
        {
            using (var bg = new SolidBrush(P.Header)) e.Graphics.FillRectangle(bg, e.Bounds);
            using (var pen = new Pen(P.Border))
            {
                e.Graphics.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                e.Graphics.DrawLine(pen, e.Bounds.Right - 1, e.Bounds.Top + 4, e.Bounds.Right - 1, e.Bounds.Bottom - 5);
            }
            var r = new Rectangle(e.Bounds.X + 6, e.Bounds.Y, e.Bounds.Width - 10, e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, ((Control)sender).Font, r, P.Ink,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
        }

        // Màu đặt sẵn theo bảng cũ được đổi sang màu tương ứng của bảng mới (chữ và nền đổi riêng, nên chữ trắng trên banner giữ nguyên).
        static Color MapFore(Color c, Palette from)
        {
            if (from == null) return c;
            int v = c.ToArgb();
            if (v == from.Ink.ToArgb()) return P.Ink;
            if (v == from.Muted.ToArgb()) return P.Muted;
            if (v == from.Link.ToArgb()) return P.Link;
            if (v == from.Good.ToArgb()) return P.Good;
            if (v == from.Warn.ToArgb()) return P.Warn;
            if (v == from.Danger.ToArgb()) return P.Danger;
            return c;
        }
        static Color MapBack(Color c, Palette from)
        {
            int v = c.ToArgb();
            if (from == null) return v == Color.White.ToArgb() ? P.Surface : c; // hộp thoại cũ dùng nền trắng
            if (v == from.Bg.ToArgb()) return P.Bg;
            if (v == from.Surface.ToArgb()) return P.Surface;
            if (v == from.Side.ToArgb()) return P.Side;
            return c;
        }

        static void Recolor(Control c, Palette from)
        {
            var f = c as Form;
            if (f != null)
            {
                f.BackColor = f.BackColor.ToArgb() == Color.White.ToArgb() || from != null && f.BackColor.ToArgb() == from.Surface.ToArgb() ? P.Surface : P.Bg;
                f.ForeColor = P.Ink;
                if (from != null) TitleBar(f);
            }
            else if (c is Button)
            {
                var b = (Button)c;
                if ((string)b.Tag == NavTag)
                {
                    b.BackColor = MapBack(b.BackColor, from == null ? LightP : from);
                    b.FlatAppearance.MouseOverBackColor = P.SideHover;
                }
                else if (b.Tag is string && ((string)b.Tag).StartsWith("theme:")) StyleButton(b);
            }
            else if (c is ListView || c is TextBox || c is ComboBox)
            {
                c.BackColor = P.Field; c.ForeColor = P.Ink;
                var cb = c as ComboBox;
                if (cb != null)
                {
                    cb.FlatStyle = FlatStyle.Standard;
                    if (cb.IsHandleCreated) ComboTheme(cb);
                }
                var tb = c as TextBox;
                if (tb != null) tb.BorderStyle = BorderStyle.FixedSingle;
                var lv = c as ListView;
                if (lv != null)
                {
                    if (!lv.VirtualMode) foreach (ListViewItem i in lv.Items) i.ForeColor = from == null ? i.ForeColor : MapFore(i.ForeColor, from);
                    if (lv.IsHandleCreated) ListTheme(lv);
                    lv.Invalidate();
                }
            }
            else
            {
                // Màu thừa hưởng từ cha đã là màu mới nên không khớp bảng cũ và được giữ nguyên.
                Color back = MapBack(c.BackColor, from), fore = MapFore(c.ForeColor, from);
                if (back.ToArgb() != c.BackColor.ToArgb()) c.BackColor = back;
                if (fore.ToArgb() != c.ForeColor.ToArgb()) c.ForeColor = fore;
            }
            foreach (Control k in c.Controls) Recolor(k, from);
        }

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] static extern int SetWindowTheme(IntPtr h, string app, string id);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int hh, uint flags);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int v, int size);

        [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);

        // Thanh cuộn tối cho danh sách; phần trống bên phải tiêu đề cột theo bảng màu.
        static void ListTheme(ListView l)
        {
            try
            {
                SetWindowTheme(l.Handle, Dark ? "DarkMode_Explorer" : "Explorer", null);
                IntPtr header = SendMessage(l.Handle, 0x101F, IntPtr.Zero, IntPtr.Zero); // LVM_GETHEADER
                if (header != IntPtr.Zero) SetWindowTheme(header, Dark ? "DarkMode_ItemsView" : "ItemsView", null);
            }
            catch (Exception) { }
        }
        static void ComboTheme(ComboBox c) { try { SetWindowTheme(c.Handle, Dark ? "DarkMode_CFD" : null, null); } catch (Exception) { } }

        static void TitleBar(Form f)
        {
            try
            {
                int on = Dark ? 1 : 0;
                if (DwmSetWindowAttribute(f.Handle, 20, ref on, 4) != 0) DwmSetWindowAttribute(f.Handle, 19, ref on, 4); // Windows 10 cũ dùng 19
                SetWindowPos(f.Handle, IntPtr.Zero, 0, 0, 0, 0, 0x0027); // NOMOVE|NOSIZE|NOZORDER|FRAMECHANGED: vẽ lại thanh tiêu đề
            }
            catch (Exception) { }
        }

        /// <summary>Biểu tượng ếch bắt ruồi nhúng trong exe (src\justAV.ico). small: cỡ khay hệ thống.</summary>
        public static Icon AppIcon(bool small)
        {
            using (var st = typeof(Theme).Assembly.GetManifestResourceStream("justAV.ico"))
                return small ? new Icon(st, SystemInformation.SmallIconSize) : new Icon(st);
        }
    }
}
