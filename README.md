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
| Tiến trình sửa/xóa hàng loạt tệp mồi (nghi mã hóa tống tiền) | Dừng và cách ly tiến trình chưa ký số ngay |
| Chương trình lạ tự thêm vào khởi động cùng Windows | Quét và hỏi ý kiến |
| Tiến trình chạy lệnh xóa bản sao lưu / tắt khôi phục / tắt Defender | Cảnh báo; chặn ngay nếu bật "cách ly cả tệp đáng ngờ" |

Không trả lời thì tệp đã cách ly vẫn nằm trong cách ly.

## Giám sát hành vi (từ bản 2.8.0)

Ngoài quét theo hash/dấu hiệu (nhận mã độc qua *tệp là gì*), justAV còn theo dõi *chương trình làm gì*, nên bắt được cả mẫu chưa từng biết. Bật/tắt ở **Tổng quan** → ô *"Chặn hành vi mã độc…"* (mặc định bật). Toàn bộ chạy user-mode, chỉ phản ứng:

- **Mồi nhử chống mã hóa tống tiền (ransomware):** justAV rải vài **tệp mồi ẩn** vào Desktop, Documents, Downloads… Tiến trình nào sửa hoặc xóa chúng bị coi là đang mã hóa hàng loạt; justAV truy thủ phạm bằng Restart Manager, và nếu đó là chương trình **chưa có chữ ký số** nằm ngoài thư mục Windows thì **dừng và cách ly ngay**. Nếu thủ phạm đã ký số hoặc không truy được, justAV **báo động to** kèm danh sách chương trình mới chạy đáng ngờ để bạn tự xử lý.
- **Canh mục tự khởi động:** chương trình vừa tự thêm vào Run/RunOnce của registry hoặc thư mục Startup sẽ được **quét ngay**; mã độc đã biết thì cách ly, chương trình lạ chưa ký số thì hỏi ý kiến.
- **Canh lệnh phá hoại:** tiến trình chạy lệnh **xóa bản sao lưu** (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`…), **tắt khôi phục** (`bcdedit`), hay **tắt Defender** (`Set-MpPreference -Disable…`) sẽ bị cảnh báo; với lệnh gần như không bao giờ hợp lệ trên máy thường, justAV **dừng tiến trình** đó khi tùy chọn *"cách ly cả tệp đáng ngờ"* đang bật.

Đây là lớp phòng thủ bổ sung, **không thay thế** driver nhân hệ điều hành của Defender: nó phản ứng sau khi hành vi bắt đầu và có thể bỏ lọt tiến trình quá ngắn. Kiểm thử của lớp này chỉ dùng mẫu vô hại tự tạo (không có mã độc thật).

## Giới hạn

- So mã hash chỉ nhận ra **đúng tệp đã biết**; chỉ cần đổi một byte là thoát. Mã độc mới hoặc nhắm riêng vào bạn thường sẽ lọt. Lớp giám sát hành vi (xem dưới) đỡ được phần nào nhưng vẫn là phản ứng, không chặn trước.
- Chạy ở user-mode: phản ứng sau khi tệp xuất hiện hoặc chương trình đã chạy (khoảng nửa giây trở lên), không chặn trước. Việc truy thủ phạm sửa tệp mồi dựa vào Restart Manager + chữ ký số; lệnh phá hoại chạy xong dưới ~0,9 giây có thể lọt khỏi vòng dò. Muốn chặn trước ở mức nhân hệ điều hành thì cần Defender.
- Không phát hiện mã độc chỉ trong bộ nhớ, rootkit, trang web lừa đảo.
- Tệp trên 16 MB: so hash toàn bộ, chỉ kiểm tra dấu hiệu ở 16 MB đầu. RAR, 7z, ISO, ZIP có mật khẩu không được giải nén.
- Không xử lý tệp trong thư mục Windows. Mã độc chạy cùng tài khoản hoặc có quyền quản trị có thể tắt ứng dụng.
- Exe chưa có chữ ký số nên có thể bị SmartScreen cảnh báo.

## Biên dịch và kiểm thử

Dùng trình biên dịch có sẵn trong Windows:

```powershell
.\build.cmd
.\build.cmd test
```

Kiểm thử chỉ dùng mẫu vô hại, cần mạng, và có thể tạo mục "AMSI Test" trong lịch sử Defender.

---

## Bộ cài một tệp (justAV-Setup.exe)

`dist\justAV-Setup.exe` (cũng có trong mỗi bản phát hành trên GitHub) tự bung `justAV.exe` + kho hash rồi cài. Dựng lại bộ cài sau khi build:

```powershell
.\build.cmd
.\installer\build-installer.cmd
```

`installer\Installer.cs` nhúng `justAV.exe`, `hashes.db`, `sources.txt` làm tài nguyên rồi chạy `justAV.exe /install`.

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
