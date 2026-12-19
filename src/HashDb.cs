using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;

namespace JustAV
{
    /// <summary>
    /// Kho hash nằm trên đĩa, gần như không tốn RAM: mỗi mục là 8 byte đầu của SHA-256 hoặc MD5,
    /// sắp xếp tăng dần, tra bằng tìm kiếm nhị phân. 1 triệu mẫu = 8 MB đĩa.
    /// </summary>
    public class HashDb : IDisposable
    {
        const int Batch = 1000000;
        const long MaxUnpacked = 4L * 1024 * 1024 * 1024;
        readonly string file;
        readonly object gate = new object();
        FileStream db;

        public HashDb(string file) { this.file = file; Reopen(); }

        public long Count { get { lock (gate) return db == null ? 0 : db.Length / 8; } }

        void Reopen()
        {
            if (db != null) { db.Dispose(); db = null; }
            if (File.Exists(file)) db = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 4096, FileOptions.RandomAccess);
        }

        static ulong Decode(byte[] b, int o)
        {
            ulong v = 0;
            for (int i = 0; i < 8; i++) v = v << 8 | b[o + i];
            return v;
        }

        public bool Contains(byte[] hash)
        {
            ulong want = Decode(hash, 0);
            var buf = new byte[8];
            lock (gate)
            {
                if (db == null) return false;
                long lo = 0, hi = db.Length / 8 - 1;
                while (lo <= hi)
                {
                    long mid = lo + (hi - lo) / 2;
                    db.Position = mid * 8;
                    if (!Next(db, buf)) return false;
                    ulong v = Decode(buf, 0);
                    if (v == want) return true;
                    if (v < want) lo = mid + 1; else hi = mid - 1;
                }
                return false;
            }
        }

        static bool Next(Stream s, byte[] buf)
        {
            int n = 0, r;
            while (n < 8 && (r = s.Read(buf, n, 8 - n)) > 0) n += r;
            return n == 8;
        }

        /// <summary>Trộn vào kho theo kiểu đọc tuần tự; tệp cũ chỉ bị thay khi tệp mới đã ghi xong.</summary>
        public long Merge(List<ulong> add)
        {
            if (add.Count == 0) return 0;
            add.Sort();
            string tmp = file + ".tmp";
            lock (gate)
            {
                long before = db == null ? 0 : db.Length / 8, after = 0;
                using (var o = new BufferedStream(new FileStream(tmp, FileMode.Create, FileAccess.Write), 65536))
                {
                    Stream old = db == null ? Stream.Null : new BufferedStream(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete), 65536);
                    using (old)
                    {
                        var buf = new byte[8]; var w = new byte[8];
                        bool more = Next(old, buf), any = false;
                        ulong cur = more ? Decode(buf, 0) : 0, last = 0;
                        int i = 0;
                        while (more || i < add.Count)
                        {
                            ulong v;
                            if (more && (i >= add.Count || cur <= add[i])) { v = cur; more = Next(old, buf); if (more) cur = Decode(buf, 0); }
                            else v = add[i++];
                            if (any && v == last) continue;
                            any = true; last = v; after++;
                            for (int k = 0; k < 8; k++) w[k] = (byte)(v >> (56 - 8 * k));
                            o.Write(w, 0, 8);
                        }
                    }
                }
                if (db != null) { db.Dispose(); db = null; }
                try { if (File.Exists(file)) File.Replace(tmp, file, null); else File.Move(tmp, file); }
                finally { Reopen(); }
                return after - before;
            }
        }

        /// <summary>Nhập tệp văn bản, CSV hoặc ZIP chứa chúng. Trả về số mục mới.</summary>
        public long Import(string path)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                bool zip = f.ReadByte() == 'P' && f.ReadByte() == 'K';
                f.Position = 0;
                if (!zip) return ImportText(f);
                long n = 0;
                using (var z = new ZipArchive(f, ZipArchiveMode.Read))
                {
                    if (z.Entries.Sum(e => e.Length) > MaxUnpacked) throw new InvalidDataException(L.T("Tệp nén quá lớn.", "The archive is too large."));
                    foreach (var e in z.Entries) using (var s = e.Open()) n += ImportText(s);
                }
                return n;
            }
        }

        long ImportText(Stream s)
        {
            long added = 0;
            var list = new List<ulong>();
            using (var r = new StreamReader(s))
            {
                string line;
                while ((line = r.ReadLine()) != null)
                {
                    Parse(line, list);
                    if (list.Count >= Batch) { added += Merge(list); list.Clear(); }
                }
            }
            return added + Merge(list);
        }

        // Dòng có SHA-256 thì chỉ lấy SHA-256 (bỏ qua imphash... cũng dài 32 ký tự); không có thì lấy MD5.
        static void Parse(string line, List<ulong> into)
        {
            if (line.StartsWith("#")) return;
            int start = -1, md5 = -1; bool sha = false, hex = true;
            for (int i = 0; i <= line.Length; i++)
            {
                char c = i < line.Length ? line[i] : ' ';
                if (char.IsLetterOrDigit(c))
                {
                    if (start < 0) { start = i; hex = true; }
                    if (!Uri.IsHexDigit(c)) hex = false;
                    continue;
                }
                if (start >= 0 && hex)
                {
                    if (i - start == 64) { sha = true; into.Add(Prefix(line, start)); }
                    else if (i - start == 32 && md5 < 0) md5 = start;
                }
                start = -1;
            }
            if (!sha && md5 >= 0) into.Add(Prefix(line, md5));
        }
        static ulong Prefix(string s, int at) { return ulong.Parse(s.Substring(at, 16), NumberStyles.HexNumber, CultureInfo.InvariantCulture); }

        public void Dispose() { lock (gate) if (db != null) { db.Dispose(); db = null; } }
    }
}
