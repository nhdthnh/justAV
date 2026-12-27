# justAV

Tác giả: **Nhữ Đình Thành**

Công cụ kiểm tra mã độc nhẹ, chạy ngầm, dành cho máy Windows không có antivirus khác hoặc cần thêm một lớp kiểm tra. **Không tương đương Microsoft Defender và không chặn được mọi mã độc.** Máy nào chạy được Defender thì nên giữ Defender.

Cần Windows 10/11 hoặc Windows Server 2016 trở lên, có .NET Framework 4.8.

## Cài đặt

Mở `justAV.exe` rồi nhấn **Cài vào máy này**, hoặc dùng dòng lệnh (không cần quyền quản trị, cài theo từng tài khoản Windows):

```powershell
.\justAV.exe /install
```

Triển khai nhiều máy, không hiện cửa sổ, kèm khóa cập nhật:

```powershell
.\justAV.exe /install /quiet /key:KHOA_CUA_BAN
```

Lỗi khi cài im lặng được ghi vào `%LOCALAPPDATA%\justAV\log.txt`. Gỡ trong **Settings → Apps**, hoặc `justAV.exe /uninstall`.

## Cập nhật dữ liệu mã độc (bắt buộc nếu máy không có Defender)

Kho mẫu ban đầu **trống**. Chưa có khóa thì gần như không nhận ra mã độc nào.

1. Đăng ký khóa miễn phí tại <https://auth.abuse.ch/>. Hãy đọc điều khoản nếu dùng cho công ty.
2. Trong justAV: **Khóa cập nhật…**, dán khóa, **Lưu và cập nhật**. Từ đó ứng dụng tải danh sách mẫu mới của MalwareBazaar mỗi giờ (danh sách gồm mẫu trong 48 giờ gần nhất).
3. Để có cả mẫu cũ: đăng nhập <https://bazaar.abuse.ch/export/>, tải bản **full** SHA-256 rồi dùng **Nhập danh sách hash…** (nhận .txt, .csv, .md5, .zip). 1 triệu mẫu chiếm khoảng 8 MB đĩa.

Nguồn công khai MalShare được tải mỗi ngày mà không cần khóa, nhưng chỉ có khoảng chục mẫu.

**Máy không có mạng / nhiều máy:** sau khi nạp dữ liệu ở một máy, chép `%LOCALAPPDATA%\justAV\hashes.db` đặt cạnh `justAV.exe` trước khi cài lần đầu ở máy khác.

**Thêm nguồn riêng:** tạo `%LOCALAPPDATA%\justAV\sources.txt`, mỗi dòng `SỐ_GIỜ https://...` (có thể dùng `{KEY}` trong URL).

## Cách xử lý

| Phát hiện | Hành động |
|---|---|
| Trùng mẫu đã biết, hoặc Defender (nếu có) xác định | Cách ly ngay, rồi hỏi: giữ / khôi phục và tin cậy / xóa |
| Đáng ngờ theo dấu hiệu, là tệp mới | Cách ly, rồi hỏi (tắt được ở Tổng quan) |
| Đáng ngờ, chương trình đang chạy | Hỏi trước, vì tắt nhầm có thể mất việc đang làm |
| Tiến trình sửa/đổi tên/xóa hàng loạt tệp trong thư mục người dùng, hoặc đổi từ 2 tệp sang đuôi mã hóa tống tiền | Dừng và cách ly tiến trình chưa ký số ngay; báo động nếu đã ký số/không truy được |
| Chương trình lạ tự thêm vào khởi động cùng Windows (Run/RunOnce, Startup, Winlogon, AppInit, IFEO) | Quét và hỏi ý kiến |
| Tiến trình chạy lệnh phá hoại: xóa bản sao lưu, tắt khôi phục/Defender/tường lửa, xóa nhật ký, tải-chạy bằng LOLBin, đánh cắp thông tin xác thực… | Cảnh báo; chặn ngay lệnh nguy hiểm cao nếu bật "cách ly cả tệp đáng ngờ" |

Không trả lời thì tệp đã cách ly vẫn nằm trong cách ly.

## Giám sát hành vi (từ bản 2.8.0, mở rộng từ bản 2.9.0)

Ngoài quét theo hash/dấu hiệu (nhận mã độc qua *tệp là gì*), justAV còn theo dõi *chương trình làm gì*, nên bắt được cả mẫu chưa từng biết. Bật/tắt ở **Tổng quan** → ô *"Chặn hành vi mã độc…"* (mặc định bật). Toàn bộ chạy user-mode, chỉ phản ứng:

- **Phát hiện mã hóa tống tiền (ransomware) — không tạo tệp mồi:** justAV theo dõi các thư mục người dùng (Desktop, Documents, Downloads, Startup…); khi hàng loạt tệp bị sửa/đổi tên/xóa trong vài giây, hoặc từ 2 tệp trở lên bị đổi sang đuôi mã hóa phổ biến (`.locked`, `.lockbit`, `.encrypted`, `.djvu`…), justAV truy thủ phạm bằng Restart Manager và nếu đó là chương trình **chưa có chữ ký số** nằm ngoài thư mục Windows thì **dừng và cách ly ngay**. Nếu thủ phạm đã ký số hoặc không truy được, justAV **báo động to** kèm danh sách chương trình mới chạy đáng ngờ để bạn tự xử lý. Bản 2.9.0 **không còn rải tệp mồi ẩn** (`zzz_justAV_vault.pdf`, `~$0_justAV_backup.docx`, `~$justAV_accounts.xlsx`) vào Desktop/Documents/Downloads nữa và tự xóa các tệp mồi cũ của bản 2.8.0 nếu còn sót.
- **Canh mục tự khởi động:** chương trình vừa tự thêm vào Run/RunOnce (kể cả `Wow6432Node` và `Policies\Explorer\Run`), thư mục Startup, Winlogon (`Shell`, `Userinit`…), AppInit_DLLs hoặc IFEO `Debugger` sẽ được **quét ngay**; mã độc đã biết thì cách ly, chương trình lạ chưa ký số thì hỏi ý kiến.
- **Canh lệnh phá hoại:** tiến trình chạy lệnh **xóa bản sao lưu** (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`…), **tắt khôi phục** (`bcdedit`, `reagentc /disable`), **tắt Defender** (`Set-MpPreference -Disable…`, `Add-MpPreference -Exclusion…`, registry `DisableAntiSpyware`, dừng dịch vụ bảo mật, `taskkill` diệt antivirus), **tắt tường lửa** (`netsh advfirewall … state off`, registry `EnableFirewall=0`), **xóa nhật ký** (`wevtutil cl`, `Clear-EventLog`), **tải-chạy bằng LOLBin** (`mshta`, `regsvr32 scrobj`, PowerShell mã hóa/ẩn/tải-rồi-chạy, `certutil -urlcache`, `bitsadmin`, `wmic process call create`) hay **đánh cắp thông tin xác thực** (`procdump lsass`, `comsvcs MiniDump`, `reg save SAM/SECURITY/SYSTEM`) sẽ bị cảnh báo; với lệnh gần như không bao giờ hợp lệ trên máy thường, justAV **dừng tiến trình** đó khi tùy chọn *"cách ly cả tệp đáng ngờ"* đang bật. Các lệnh như `reg add … Run/Winlogon/IFEO`, tạo tác vụ định kỳ đáng ngờ hoặc tạo tài khoản admin cũng được cảnh báo.

## Nhận diện mã độc mở rộng (từ bản 2.9.0)

- Bổ sung nhiều quy tắc heuristic cho kịch bản (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.hta`, `.reg`, `.inf`, `.sct`…): vượt AMSI, reflection/`FromBase64String` để nạp mã, tắt tường lửa/khôi phục/Defender/Windows Update, xóa nhật ký, thêm loại trừ Defender, đánh cắp LSASS/SAM, LOLBin tải mã từ mạng, tiêm tiến trình, khóa lưu trữ registry, tác vụ định kỳ, đánh cắp dữ liệu trình duyệt.
- Bổ sung quy tắc chuỗi trong tệp PE: tiêm tiến trình APC/hollowing, vượt AMSI, ghi chú tống tiền (`.onion`/bitcoin), Mimikatz, tắt Defender/tường lửa/khôi phục, `wbadmin delete catalog`, đánh cắp dữ liệu trình duyệt, xóa nhật ký.
- Kiểm tra thêm lối tắt `.lnk` chạy PowerShell ẩn/mã hóa hoặc lệnh từ mạng, và bắt đuôi kép ngụy trang với `.lnk`, `.docm`, `.xlsm`, `.pptm`…

Đây là lớp phòng thủ bổ sung, **không thay thế** driver nhân hệ điều hành của Defender: nó phản ứng sau khi hành vi bắt đầu và có thể bỏ lọt tiến trình quá ngắn. Kiểm thử của lớp này chỉ dùng mẫu vô hại tự tạo (không có mã độc thật).

## Bảo vệ nâng cao (từ bản 3.0.0)

Trang **Nâng cao** gom các lớp bảo vệ mới. Các thao tác ghi vào hệ thống (dịch vụ, AMSI, hosts, Security Center) cần quyền quản trị nên Windows sẽ hỏi UAC:

- **Quét tiến trình và bộ nhớ** (nút ở trang **Quét**, cũng chạy kèm *Quét nhanh*): kiểm tra tệp chính và mô-đun đã nạp của các tiến trình đang chạy (bỏ qua tệp đã ký số trong thư mục Windows), đọc các vùng nhớ riêng đã commit để tìm PE nhúng (reflective DLL/shellcode) và mẫu thử nằm trong bộ nhớ. Kết quả trong bộ nhớ không thể cách ly như tệp nên chỉ hiện để bạn xử lý (ví dụ dừng tiến trình).
- **Quét hệ thống / dấu hiệu rootkit** (nút ở trang **Quét**, cũng chạy kèm *Quét nhanh*): kiểm tra mục tự khởi động mở rộng (Run/RunOnce 32/64-bit, Policies, Winlogon `Shell`/`Userinit`, AppInit_DLLs, IFEO `Debugger`, thư mục Startup), dịch vụ chạy từ thư mục người dùng hoặc qua trình thông dịch (`cmd`, `powershell`, `mshta`…), `BootExecute` lạ, và tệp `hosts` bị sửa để chặn tên miền cập nhật/diệt virus/ngân hàng.
- **Chặn web độc hại / lừa đảo qua tệp hosts:** tải danh sách tên miền từ URLhaus, chèn vào `C:\Windows\System32\drivers\etc\hosts` giữa hai dòng đánh dấu của justAV để có thể gỡ sạch. abuse.ch đã ngừng tải không cần khóa từ tháng 10/2026: nếu đã nhập khóa abuse.ch (cùng khóa dùng cho MalwareBazaar), justAV dùng nguồn xuất chính thức `https://urlhaus-api.abuse.ch/v2/files/exports/<khóa>/hostfile.txt`; nếu chưa có khóa, justAV dùng bản lọc hosts URLhaus công khai của dự án `malware-filter` (`https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt`). Ô tự động tải lại mỗi 12 giờ chỉ cập nhật danh sách đệm (không ngầm xin quyền ghi hosts); bấm **Bật chặn web (hosts, UAC)** để áp dụng bản mới. Tệp hosts được sao lưu một lần thành `hosts.justav.bak`. Từ bản 3.0.3, trang **Web bị chặn** liệt kê toàn bộ tên miền trong danh sách, có ô tìm kiếm và cho biết tên miền nào đang chặn (đã nằm trong tệp hosts), tên miền nào mới tải về và chưa áp dụng.
- **AMSI provider (`JustAV.Amsi.dll`):** đăng ký COM in-proc + `HKLM\SOFTWARE\Microsoft\AMSI\Providers` để PowerShell, VBScript, JScript, mshta… hỏi justAV ngay trước khi chạy script; justAV chấm điểm bằng bộ luật `SCRIPT`/`MACRO`/`PE` (cùng `rules.txt`) và trả `AMSI_RESULT_DETECTED` khi điểm ≥ 50. Cài DLL cạnh `justAV.exe` rồi bật trong trang **Nâng cao** (hoặc `justAV.exe /amsi install` với quyền quản trị).
- **Dịch vụ canh gác và tự bảo vệ:** dịch vụ Windows `justAVWatchdog` (tùy chọn, cài từ trang **Nâng cao** hoặc `justAV.exe /service install`) chạy dưới tài khoản SYSTEM, khởi động trước khi đăng nhập, theo dõi từng phiên và khởi động lại `justAV.exe /minimized` nếu bị tắt; đồng thời phần user-mode tự khôi phục mục `HKCU\...\Run\justAV` nếu bị xóa.
- **Quét tự động theo lịch:** mặc định bật, quét nhanh trong nền mỗi 24 giờ (chọn 6/12/24/72 giờ ở trang **Nâng cao**); kết quả đi qua đúng luồng cách ly và cảnh báo như quét thủ công.
- **Mở rộng giải nén và macro Office:** giải nén TAR/CAB và (trên Windows 10/11 có `tar.exe`) 7z/RAR/ISO vào thư mục tạm có giới hạn thời gian/dung lượng rồi quét nội dung bên trong; kiểm tra macro VBA trong `.docm`, `.xlsm`, `.pptm` (và `.vba`/`.bas`) với các quy tắc `MACRO` (AutoOpen kèm `CreateObject`/`Shell`/tải từ mạng, lệnh phá hoại…).
- **Windows Security Center:** đăng ký justAV vào WMI `root\SecurityCenter2` (`AntiVirusProduct`) để Windows Security Center có bản ghi justAV. Một số bản Windows chỉ hiển thị đầy đủ sản phẩm bảo mật bên thứ ba khi được Microsoft chứng nhận.

Gỡ cài đặt sẽ gom việc gỡ dịch vụ, AMSI, hosts và Security Center vào một lần UAC (lệnh `justAV.exe /cleanup`).

## Giới hạn

- So mã hash chỉ nhận ra **đúng tệp đã biết**; chỉ cần đổi một byte là thoát. Mã độc mới hoặc nhắm riêng vào bạn thường sẽ lọt. Lớp giám sát hành vi (xem dưới) đỡ được phần nào nhưng vẫn là phản ứng, không chặn trước.
- Chạy ở user-mode: phản ứng sau khi tệp xuất hiện hoặc chương trình đã chạy (khoảng nửa giây trở lên), không chặn trước. Việc truy thủ phạm mã hóa tống tiền dựa vào Restart Manager + chữ ký số; lệnh phá hoại chạy xong dưới ~0,9 giây có thể lọt khỏi vòng dò. Muốn chặn trước ở mức nhân hệ điều hành thì cần Defender.
- Quét bộ nhớ và quét hệ thống chạy user-mode, chỉ đọc được tiến trình cùng quyền (bỏ qua tiến trình bảo vệ), không phát hiện rootkit kernel; quét PE trong bộ nhớ chỉ là heuristic. Chặn web bằng hosts chỉ chặn theo tên miền đã biết (DNS), không quét nội dung HTTPS và không thay thế trình duyệt/nhà cung cấp DNS bảo mật.
- Tệp trên 16 MB: so hash toàn bộ, chỉ kiểm tra dấu hiệu ở 16 MB đầu. 7z/RAR/ISO cần `tar.exe` (có sẵn từ Windows 10 1803); tệp nén có mật khẩu, định dạng lạ hoặc giải nén quá lâu/chứa quá nhiều tệp chỉ được quét một phần. Macro chỉ được chấm điểm heuristic, không chạy thử.
- AMSI provider, dịch vụ canh gác và Security Center cần quyền quản trị và có thể bị chính sách công ty chặn; Security Center trên Windows 10/11 có thể yêu cầu sản phẩm được Microsoft chứng nhận để hiển thị trạng thái đầy đủ.
- Không xử lý tệp trong thư mục Windows. Mã độc chạy cùng tài khoản hoặc có quyền quản trị có thể tắt ứng dụng.
- Exe chưa có chữ ký số nên có thể bị SmartScreen cảnh báo.

## Biên dịch và kiểm thử

Dùng trình biên dịch có sẵn trong Windows:

```powershell
.\build.cmd
.\build.cmd test
```

Kiểm thử chỉ dùng mẫu vô hại, cần mạng, và có thể tạo mục "AMSI Test" trong lịch sử Defender.

`build.cmd` tạo `justAV.exe` và `JustAV.Amsi.dll` (AMSI provider). Giữ `JustAV.Amsi.dll` cạnh `justAV.exe` để bật được AMSI; nếu thiếu DLL, nút bật AMSI sẽ báo lỗi và các tính năng khác vẫn chạy bình thường.

---

## Bộ cài một tệp (justAV-Setup.exe)

`dist\justAV-Setup.exe` (cũng có trong mỗi bản phát hành trên GitHub) tự bung `justAV.exe` + `JustAV.Amsi.dll` + kho hash rồi cài. Dựng lại bộ cài sau khi build:

```powershell
.\build.cmd
.\installer\build-installer.cmd
```

`installer\Installer.cs` nhúng `justAV.exe`, `JustAV.Amsi.dll`, `hashes.db`, `sources.txt` làm tài nguyên rồi chạy `justAV.exe /install`.

Mở bộ cài sẽ hiện cửa sổ chọn ngôn ngữ **Tiếng Việt / English** (mặc định theo ngôn ngữ Windows). Hộp thoại gỡ cài đặt dùng ngôn ngữ đã chọn. Trong Settings → Apps, justAV hiện nhà phát hành **ThanhNhuDinh** và dung lượng.

- Cài im lặng nhiều máy kèm khóa: `"justAV-Setup.exe" /quiet /key:KHOA_CUA_BAN`
- Chọn ngôn ngữ khi cài im lặng: thêm `/lang:en` hoặc `/lang:vi`
- Khóa được mã hóa theo tài khoản Windows của từng máy (DPAPI), **không** nhúng sẵn trong bộ cài.

## Tiếng Việt / English (từ bản 2.7.0)

Nút **Language: English / Ngôn ngữ: Tiếng Việt** ở góc dưới thanh bên đổi ngôn ngữ toàn bộ giao diện (cửa sổ, menu khay, thông báo, hộp thoại, cảnh báo) ngay lập tức; lựa chọn được lưu lại. Lần đầu chạy, justAV dùng ngôn ngữ đã chọn trong bộ cài, nếu không có thì theo ngôn ngữ Windows. Dòng nhật ký đã ghi giữ nguyên ngôn ngữ lúc ghi; tên mẫu phát hiện (như `Hash.MaDocDaBiet`) không dịch.

## Quét nền, tạm tắt bảo vệ, thoát (từ bản 2.6.0)

- **Đóng cửa sổ khi đang quét:** việc quét chạy tiếp trong nền, có thông báo ở khay. Quét xong sẽ báo kết quả; có phát hiện thì nhấn thông báo để xem và cách ly.
- **Tạm tắt bảo vệ:** nhấp phải biểu tượng khay → **Tạm tắt bảo vệ…** (hoặc bỏ chọn ô *Bảo vệ thời gian thực* ở Tổng quan). Hộp thoại cảnh báo hỏi tắt bao lâu: 15 phút, 1 giờ, đến khi khởi động lại máy, hoặc đến khi tự bật lại. Trong lúc tắt, biểu tượng khay có **dấu X đỏ**. Bật lại ngay bằng **Bật lại bảo vệ**.
- **Thoát:** **Thoát (ngừng bảo vệ)…** hỏi xác nhận kèm cảnh báo máy sẽ không được bảo vệ. Cập nhật tự động và gỡ cài đặt vẫn tắt justAV mà không hỏi.

## Giao diện sáng / tối (từ bản 2.5.0)

Nút **Giao diện tối / Giao diện sáng** ở góc dưới thanh bên đổi chế độ ngay, không cần khởi động lại; lựa chọn được lưu lại. Lần đầu chạy, justAV theo chế độ ứng dụng của Windows (Settings → Personalization → Colors). Chế độ tối áp dụng cho cửa sổ chính, hộp thoại, cảnh báo, thanh tiêu đề và thanh cuộn (Windows 10 1809 trở lên). Màu chữ ở cả hai chế độ đạt độ tương phản tối thiểu 4.5:1.

## Giám sát tường lửa (từ bản 2.2.0)

Trang **Tường lửa** liệt kê mọi rule của Tường lửa Windows (vào/ra, cho phép/chặn, chương trình hoặc dịch vụ, giao thức/cổng, hồ sơ mạng) và trạng thái bật/tắt của ba hồ sơ Domain, Private, Public. Lọc theo loại hoặc gõ tên chương trình để tìm; **Mở Windows Firewall** để sửa (cần quyền quản trị).

- Cứ 60 giây justAV đọc lại toàn bộ rule (không cần quyền quản trị) và so với lần trước (`%LOCALAPPDATA%\justAV\firewall.txt`): rule **thêm, xóa, bật, tắt** và hồ sơ tường lửa bị **tắt** được ghi Nhật ký và báo ở khay hệ thống (tắt thông báo được trên trang Tường lửa).
- **Đáng chú ý** (màu cam, cảnh báo đỏ khi vừa xuất hiện): rule cho phép kết nối VÀO cho chương trình nằm trong thư mục người dùng, AppData, Temp, Downloads, ProgramData, hoặc rule mở mọi cổng cho mọi chương trình — kiểu rule mã độc hay tự thêm để mở cửa hậu.
- justAV không tự xóa rule. Thay đổi xảy ra khi justAV không chạy được báo ở lần đọc đầu tiên sau khi chạy lại.

### Điều khiển tường lửa (từ bản 2.3.0)

Mọi thao tác dưới đây cần quyền quản trị: Windows sẽ hỏi xác nhận (UAC) mỗi lần. Thay đổi do bạn làm trong justAV chỉ ghi Nhật ký, không bật cảnh báo.

| Muốn | Bấm |
|---|---|
| Bật/tắt tường lửa cho mọi mạng | Nút trắng trong khung trạng thái (tắt thì hỏi lại và nhắc bật lại) |
| Không cho một chương trình dùng mạng | **Chặn một chương trình…** → chọn .exe → chặn ra Internet / chặn kết nối vào / cả hai |
| Cho máy khác kết nối vào một chương trình (game LAN, chia sẻ, điều khiển từ xa), hoặc gỡ chặn | **Cho phép một chương trình…** |
| Mở/chặn một cổng | **Mở hoặc chặn cổng…** → số cổng (80, 80,443 hoặc 5000-5010), TCP/UDP/cả hai |
| Bật/tắt hoặc xóa rule có sẵn | Chọn rule → **Tắt/Bật rule đã chọn** (hoặc nhấn đúp) / **Xóa rule đã chọn** |
| Mọi thứ khác | **Nâng cao…** (mở Windows Defender Firewall with Advanced Security) |

Rule do justAV tạo có tên bắt đầu bằng `justAV –`, thuộc nhóm `justAV` và nằm đầu danh sách (bộ lọc **Do justAV tạo**). Xóa rule do Windows hoặc chương trình khác tạo sẽ bị cảnh báo — nên **tắt** thay vì xóa. Kỹ thuật: justAV ghi lệnh ra tệp tạm rồi chạy `justAV.exe /fw <tệp>` với quyền quản trị.

## Cập nhật ứng dụng qua GitHub Releases

justAV tự hỏi <https://github.com/nhdthnh/justAV/releases/latest> 20 giây sau khi khởi động rồi cứ 6 giờ một lần (nút **Kiểm tra phiên bản mới** ở Tổng quan, hoặc menu khay, để hỏi ngay).

- Có bản mới hơn thì tải tệp `justAV.exe` đính kèm bản phát hành, kiểm tra **mã SHA-256 do GitHub cung cấp**, kiểm tra tên + phiên bản chương trình, rồi chạy `justAV.exe /install /quiet`: bản đang chạy thoát, bản mới chép đè vào `%LOCALAPPDATA%\Programs\justAV` và khởi động lại. Cách ly, khóa, kho hash, cài đặt được giữ nguyên.
- Bỏ chọn **Tự động tải và cài phiên bản justAV mới** nếu muốn tự quyết; khi đó chỉ có thông báo.
- Chỉ tải từ máy chủ GitHub qua HTTPS. Exe chưa ký số, nên ai chiếm được tài khoản GitHub của repo cũng phát hành được bản giả — hãy bật xác thực hai lớp cho tài khoản.

### Phát hành phiên bản mới

1. Tăng `Program.Version` trong `src/Agent.cs` (ví dụ `2.2.0`), commit, đẩy lên `main`.
2. Tạo và đẩy tag trùng phiên bản:

```powershell
git tag v2.2.0
git push origin v2.2.0
```

GitHub Actions (`.github/workflows/release.yml`) build và tạo Release kèm `justAV.exe` và `justAV-Setup.exe`. Tag không khớp phiên bản thì workflow báo lỗi, không phát hành.

**Chuyển từ bản cũ "Lá Chắn":** cài justAV sẽ tự tắt và gỡ LaChanAV, chuyển dữ liệu `%LOCALAPPDATA%\LaChanAV` sang `%LOCALAPPDATA%\justAV`.

## Khóa cập nhật abuse.ch

Nếu khóa báo lỗi **"Email address not confirmed"**: mở email abuse.ch và bấm link xác nhận tài khoản, sau đó khóa mới tải được dữ liệu. Không bao giờ ghi khóa vào tệp dùng chung — mỗi máy tự nhập một lần.

## Đối chiếu đám mây VirusTotal (bắt được cả mã độc trong crack)

Kho nội bộ chỉ biết mẫu đã có. Để bắt những tệp lạ — nhất là mã độc đi kèm crack — justAV đối chiếu **mã hash SHA-256** của tệp với khoảng 70 chương trình diệt virus trên VirusTotal.

- Mở justAV → **"Khóa VirusTotal…"** → dán khóa API miễn phí (lấy tại `virustotal.com` → *my-apikey*) → Lưu.
- Chỉ **mã hash** được gửi đi, không bao giờ gửi nội dung tệp hay đường dẫn. Khóa mã hóa theo tài khoản Windows (DPAPI).
- Chỉ tệp **có thể chạy, chưa ký số đáng tin, nằm ngoài thư mục Windows** mới được tra cứu. Tệp đã ký số tin cậy thì bỏ qua.
- Có giới hạn nhịp (~4 lượt/phút, ~450/ngày) và bộ nhớ đệm 14 ngày (`vtcache.txt`) để hợp gói miễn phí.
- Khi từ **4 máy quét trở lên** báo độc, tệp bị **cách ly ngay rồi hỏi ý kiến** như phát hiện thường (`VirusTotal.<số>`); VirusTotal chưa biết (404) thì để nguyên.

**Giới hạn:** đây là máy quét theo hash + đối chiếu đám mây; phần giám sát hành vi nằm ở mục riêng bên trên. Crack bị nén mà VirusTotal chưa thấy, hoặc mẫu vừa chỉnh sửa, vẫn có thể lọt qua bước quét — khi đó chỉ còn trông vào lớp giám sát hành vi lúc nó chạy. Và crack thường bắt người dùng tắt antivirus/chạy quyền admin — không công cụ nào cứu được bước đó.

## Kiểm thử trong máy ảo

Thư mục `Kiem thu VM` có script kiểm thử **an toàn bằng EICAR** (không phải virus thật, không thể lây). Xem `Kiem thu VM\README-VM.md`. Luôn **tắt mạng máy ảo** trước khi chạy.
