using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;

namespace JustAV
{
    /// <summary>
    /// Quét nhanh tự động theo lịch (mặc định mỗi 24 giờ) ở nền. Kết quả đi qua đúng luồng cách ly / cảnh báo
    /// như quét thủ công. Thời điểm quét gần nhất lưu trong settings để không quét lại khi mở lại ứng dụng.
    /// </summary>
    public class Scheduler : IDisposable
    {
        readonly Core core;
        readonly Action<Finding> detected;
        Timer timer;
        int running;

        public Scheduler(Core core, Action<Finding> detected) { this.core = core; this.detected = detected; }

        public void Start()
        {
            if (timer != null) return;
            timer = new Timer(_ => Tick(), null, 120000, 60000); // quét lần đầu sau 2 phút nếu đã đến hạn
        }

        public void Reschedule()
        {
            if (timer != null) timer.Change(60000, 60000);
        }

        /// <summary>Kiểm tra thuần: đã đến hạn quét chưa? (kiểm thử được, không cần đồng hồ thật).</summary>
        public static bool IsDue(string lastTicks, long nowTicks, double hours)
        {
            if (hours < 1) hours = 1;
            if (hours > 168) hours = 168;
            long last;
            if (string.IsNullOrEmpty(lastTicks) || !long.TryParse(lastTicks, NumberStyles.Integer, CultureInfo.InvariantCulture, out last)) return true;
            if (last <= 0 || nowTicks < last) return true;
            return nowTicks - last >= (long)(hours * TimeSpan.TicksPerHour);
        }

        void Tick()
        {
            try
            {
                if (core.Get("schedScan", "1") != "1") return;
                double hours;
                if (!double.TryParse(core.Get("schedScanHours", "24"), NumberStyles.Float, CultureInfo.InvariantCulture, out hours)) hours = 24;
                long now = DateTime.UtcNow.Ticks;
                if (!IsDue(core.Get("schedScanLast", ""), now, hours)) return;
                if (Interlocked.CompareExchange(ref running, 1, 0) != 0) return;
                DateTime started = DateTime.UtcNow;
                core.Log(L.T("Quét định kỳ", "Scheduled scan"), L.T("Bắt đầu quét nhanh tự động.", "Automatic quick scan started."));
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { Run(); }
                    catch (Exception ex) { core.Log(L.T("Quét định kỳ", "Scheduled scan"), L.T("Lỗi: ", "Error: ") + ex.Message); }
                    finally
                    {
                        core.Set("schedScanLast", started.Ticks.ToString(CultureInfo.InvariantCulture));
                        Interlocked.Exchange(ref running, 0);
                    }
                });
            }
            catch (Exception) { } // luồng hẹn giờ không được chết
        }

        void Run()
        {
            var job = new ScanJob(core.Engine);
            job.Run(Targets.Quick());
            bool sus = core.Get("quarantineSuspicious", "1") == "1";
            int bad = 0, quarantined = 0;
            foreach (var r in job.Found)
            {
                if (r.Level != Level.Malicious && !(r.Level == Level.Suspicious && sus)) continue;
                if (r.Level == Level.Malicious) bad++;
                QItem item = null; string error = null;
                try { item = core.Quarantine.Add(r); if (item != null) quarantined++; }
                catch (IOException ex) { error = ex.Message; }
                catch (UnauthorizedAccessException ex) { error = ex.Message; }
                var h = detected; if (h != null) h(new Finding { Result = r, Item = item, Error = error });
            }
            core.Log(L.T("Quét định kỳ", "Scheduled scan"),
                L.T("Hoàn tất: đã kiểm tra ", "Finished: checked ") + job.Scanned.ToString("N0") + L.T(" tệp, phát hiện ", " files, found ") + job.Found.Count
                + L.T(" mục, cách ly ", " item(s), quarantined ") + quarantined
                + (bad > 0 ? L.T(" (có mã độc)", " (malware included)") : "") + ".");
        }

        public void Dispose() { if (timer != null) { timer.Dispose(); timer = null; } }
    }
}
