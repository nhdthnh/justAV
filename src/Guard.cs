using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace JustAV
{
    /// <summary>Hộp thoại xác nhận trước khi tắt bảo vệ hoặc thoát, và biểu tượng khay có dấu X đỏ khi bảo vệ đang tắt.</summary>
    static class Guard
    {
        public struct PauseChoice { public int Minutes; public bool UntilResumed; }

        static string[] PauseOptions { get { return new[]
        {
            L.T("15 phút", "15 minutes"),
            L.T("1 giờ", "1 hour"),
            L.T("Đến khi khởi động lại máy\nLần mở justAV sau (khởi động lại máy) bảo vệ tự bật lại.", "Until the PC restarts\nProtection turns back on the next time justAV starts (after a restart)."),
            L.T("Đến khi tôi bật lại\nBảo vệ tắt cả sau khi khởi động lại máy. Không khuyên dùng.", "Until I turn it back on\nProtection stays off even after a restart. Not recommended.")
        }; } }

        /// <summary>Hỏi tắt bảo vệ bao lâu. null nếu người dùng hủy.</summary>
        public static PauseChoice? AskPause(IWin32Window owner)
        {
            int c = Ask(owner, L.T("justAV – Tạm tắt bảo vệ", "justAV – Pause protection"), L.T("Tạm tắt bảo vệ thời gian thực?", "Pause real-time protection?"),
                L.T("Trong lúc tắt, tệp tải về, USB và chương trình mới chạy sẽ KHÔNG được kiểm tra. Mã độc có thể lọt vào máy mà không có cảnh báo. Chỉ tắt khi thật cần (ví dụ cài phần mềm bị báo nhầm), và đừng mở tệp lạ trong lúc này.", "While paused, downloads, USB drives and newly started programs will NOT be checked. Malware can get onto this PC without any warning. Only pause when really needed (for example to install software that is falsely flagged), and do not open unknown files meanwhile."),
                L.T("Tạm tắt", "Pause"), PauseOptions);
            if (c < 0) return null;
            return new PauseChoice { Minutes = c == 0 ? 15 : c == 1 ? 60 : 0, UntilResumed = c == 3 };
        }

        /// <summary>Bảo vệ đang bật: hỏi rồi tạm tắt. Đang tắt: bật lại ngay (không cần hỏi).</summary>
        public static void PauseOrResume(Core core, IWin32Window owner)
        {
            if (core.Monitor == null) { core.Resume(); return; }
            var c = AskPause(owner);
            if (c != null) core.Pause(c.Value.Minutes, c.Value.UntilResumed);
        }

        /// <summary>Hỏi trước khi thoát hẳn justAV.</summary>
        public static bool ConfirmExit(IWin32Window owner, bool scanning)
        {
            return Ask(owner, L.T("justAV – Thoát", "justAV – Exit"), L.T("Thoát justAV và ngừng bảo vệ?", "Exit justAV and stop protection?"),
                L.T("Khi thoát, máy KHÔNG còn được bảo vệ thời gian thực: tệp mới, USB và chương trình mới chạy sẽ không được kiểm tra, cảnh báo tường lửa và cập nhật dữ liệu mã độc cũng dừng.", "After exiting, this PC is NO longer protected in real time: new files, USB drives and newly started programs will not be checked, and firewall alerts and malware database updates stop too.")
                + (scanning ? L.T("\n\nLần quét đang chạy sẽ bị hủy.", "\n\nThe running scan will be cancelled.") : "")
                + L.T("\n\njustAV chỉ chạy lại khi bạn mở nó hoặc khởi động lại máy. Nếu chỉ muốn tắt bảo vệ một lúc, hãy dùng \"Tạm tắt bảo vệ…\" để justAV tự bật lại.", "\n\njustAV only runs again when you open it or restart the PC. To turn protection off for a while, use \"Pause protection…\" so justAV turns itself back on."),
                L.T("Thoát", "Exit"), null) == 0;
        }

        /// <summary>Hộp thoại cảnh báo có dải đỏ; options null thì chỉ có nút xác nhận/hủy. Trả về lựa chọn, 0 khi không có lựa chọn, -1 nếu hủy.</summary>
        static int Ask(IWin32Window owner, string caption, string heading, string text, string ok, string[] options)
        {
            options = options ?? new string[0];
            using (var d = new Form { Text = caption, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = owner == null,
                StartPosition = owner == null ? FormStartPosition.CenterScreen : FormStartPosition.CenterParent, Font = new Font("Segoe UI", 10f), BackColor = Theme.Surface, TopMost = owner == null,
                AutoScaleDimensions = new SizeF(96, 96), AutoScaleMode = AutoScaleMode.Dpi, ClientSize = new Size(560, 10) })
            {
                try { d.Icon = Theme.AppIcon(false); } catch (Exception) { }
                var head = new Label { Text = "⚠  " + heading, Dock = DockStyle.Top, Height = 50, ForeColor = Color.White, BackColor = Theme.DangerBg,
                    Font = new Font("Segoe UI Semibold", 12f), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(18, 0, 0, 0) };
                int textH = TextRenderer.MeasureText(text, d.Font, new Size(520, 0), TextFormatFlags.WordBreak).Height + 12;
                var body = new Label { Text = text, Dock = DockStyle.Top, Height = textH, ForeColor = Theme.Ink };
                var radios = options.Select((o, i) => new RadioButton { Text = o, Dock = DockStyle.Top, Height = o.Contains("\n") ? 50 : 30, Checked = i == 0 }).ToArray();
                var row = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 52, WrapContents = false, Padding = new Padding(0, 10, 0, 0) };
                var okBtn = Theme.Btn(ok, true, () => d.DialogResult = DialogResult.OK);
                okBtn.BackColor = Theme.DangerBg; okBtn.FlatAppearance.BorderColor = Theme.DangerBg; okBtn.Tag = null; // nút nguy hiểm: luôn đỏ
                var cancel = Theme.Btn(L.T("Hủy", "Cancel"), false, () => d.DialogResult = DialogResult.Cancel);
                row.Controls.Add(okBtn); row.Controls.Add(cancel);
                var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 14, 20, 8) };
                pad.Controls.Add(row);
                for (int i = radios.Length - 1; i >= 0; i--) pad.Controls.Add(radios[i]);
                if (radios.Length > 0) pad.Controls.Add(new Label { Text = L.T("Tắt trong bao lâu?", "Pause for how long?"), Dock = DockStyle.Top, Height = 28, Font = new Font("Segoe UI Semibold", 10f) });
                pad.Controls.Add(body);
                d.Controls.Add(pad); d.Controls.Add(head);
                d.ClientSize = new Size(560, 50 + 14 + textH + (radios.Length > 0 ? 28 + radios.Sum(r => r.Height) : 0) + 52 + 12);
                d.AcceptButton = okBtn; d.CancelButton = cancel;
                d.Shown += (s, e) => cancel.Focus(); // mặc định là Hủy để Enter không tắt nhầm
                Theme.Apply(d);
                if (d.ShowDialog(owner) != DialogResult.OK) return -1;
                return radios.Length == 0 ? 0 : Array.FindIndex(radios, r => r.Checked);
            }
        }

        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

        /// <summary>Biểu tượng khay có huy hiệu tròn đỏ dấu X ở góc dưới phải. Tạo một lần, giữ đến khi thoát.</summary>
        public static Icon Disabled(Icon baseIcon)
        {
            var sz = baseIcon.Size;
            using (var bmp = new Bitmap(sz.Width, sz.Height))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.DrawIcon(baseIcon, new Rectangle(Point.Empty, sz));
                    float r = sz.Width * 0.62f, x = sz.Width - r, y = sz.Height - r;
                    using (var white = new SolidBrush(Color.White)) g.FillEllipse(white, x - 1, y - 1, r + 1, r + 1);
                    using (var red = new SolidBrush(Color.FromArgb(214, 36, 46))) g.FillEllipse(red, x, y, r - 1, r - 1);
                    float m = r * 0.3f, w = Math.Max(1.6f, sz.Width / 9f);
                    using (var pen = new Pen(Color.White, w) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                    {
                        g.DrawLine(pen, x + m, y + m, x + r - 1 - m, y + r - 1 - m);
                        g.DrawLine(pen, x + r - 1 - m, y + m, x + m, y + r - 1 - m);
                    }
                }
                IntPtr h = bmp.GetHicon();
                var icon = (Icon)Icon.FromHandle(h).Clone();
                DestroyIcon(h);
                return icon;
            }
        }
    }
}
