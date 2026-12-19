using System;

namespace JustAV
{
    /// <summary>Ngôn ngữ giao diện: Tiếng Việt (mặc định) hoặc English. Mỗi chuỗi hiển thị viết L.T("tiếng Việt", "English").</summary>
    static class L
    {
        public static bool En { get; private set; }
        public static string Code { get { return En ? "en" : "vi"; } }

        /// <summary>Báo sau khi đổi ngôn ngữ (để dựng lại cửa sổ và menu khay).</summary>
        public static event Action Changed;

        public static void Init(string code) { En = code == "en"; }

        public static string T(string vi, string en) { return En ? en : vi; }

        /// <summary>Đổi ngôn ngữ, lưu vào cài đặt và mục gỡ cài đặt (để hộp thoại gỡ cũng dùng ngôn ngữ này).</summary>
        public static void Set(Core core, bool en)
        {
            if (en == En) return;
            En = en;
            core.Set("lang", Code);
            Setup.SaveLang(Code);
            var h = Changed; if (h != null) h();
        }
    }
}
