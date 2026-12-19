using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace JustAV
{
    /// <summary>Tạo lối tắt bằng API Unicode (WScript.Shell lỗi với tên tiếng Việt).</summary>
    static class Shortcut
    {
        [ComImport, Guid("00021401-0000-0000-C000-000000000046")] class ShellLink { }

        // Chỉ khai báo đúng thứ tự vtable; các hàm không dùng để tham số tối giản.
        [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellLinkW
        {
            void GetPath(IntPtr f, int n, IntPtr d, uint flags);
            void GetIDList(out IntPtr p); void SetIDList(IntPtr p);
            void GetDescription(IntPtr s, int n); void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string s);
            void GetWorkingDirectory(IntPtr s, int n); void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string s);
            void GetArguments(IntPtr s, int n); void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string s);
            void GetHotkey(out short k); void SetHotkey(short k);
            void GetShowCmd(out int c); void SetShowCmd(int c);
            void GetIconLocation(IntPtr s, int n, out int i); void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string s, int i);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string s, uint r);
            void Resolve(IntPtr h, uint f);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string s);
        }

        [DllImport("shell32.dll")] static extern void SHChangeNotify(int eventId, uint flags, IntPtr a, IntPtr b);
        /// <summary>Báo Explorer vẽ lại biểu tượng (lối tắt cũ có thể còn giữ ảnh trống trong bộ nhớ đệm).</summary>
        public static void RefreshIcons() { SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero); } // SHCNE_ASSOCCHANGED

        public static void Create(string link, string target)
        {
            object o = new ShellLink();
            try { var l = (IShellLinkW)o; l.SetPath(target); l.SetIconLocation(target, 0); l.SetDescription(L.T("justAV – diệt mã độc", "justAV – malware protection")); ((IPersistFile)o).Save(link, true); }
            finally { Marshal.FinalReleaseComObject(o); }
        }
    }
}
