# windows-deep-scan: quét sâu máy Windows

Quét **chỉ đọc** một máy Windows để tìm mã độc, dấu hiệu xâm nhập, cơ chế bám trụ, bí mật bị lộ,
và điểm yếu cấu hình hoặc phần mềm. Kết quả là một báo cáo HTML.

Có hai cách dùng:
- **Có Claude Code:** Claude chạy script, phân loại kết quả, tra phiên bản online, rồi viết báo cáo tiếng Việt đã lọc.
- **Không có Claude:** tự chạy script PowerShell, mở `report.html` tự sinh.

> Script chỉ quét **máy nó đang chạy**, không quét qua mạng. Muốn quét máy nào thì chạy trên máy đó.

---

## 1. Yêu cầu

- Windows 10/11 hoặc Windows Server 2016 trở lên.
- Windows PowerShell 5.1 (có sẵn trên Windows).
- Nên có quyền admin. Không có admin vẫn chạy được, nhưng thiếu một số phần (xem mục 6).
- Không cần cài thêm gì, không cần Internet.

## 2. Cài đặt

Giải nén vào thư mục skill của Claude Code. Dùng đường dẫn này kể cả khi không có Claude, cho thống nhất:

```powershell
Expand-Archive -Path "$env:USERPROFILE\Downloads\windows-deep-scan-skill.zip" -DestinationPath "$env:USERPROFILE\.claude\skills" -Force
```

Nếu file được tải qua trình duyệt, email hoặc chat, phải gỡ cờ "tải từ Internet":

```powershell
Get-ChildItem "$env:USERPROFILE\.claude\skills\windows-deep-scan" -Recurse | Unblock-File
```

Kiểm tra lại: phải có `SKILL.md`, `README.md`, `scripts\Invoke-DeepScan.ps1` và `references\`.
Gói zip có kèm skill `ir-windows` (kịch bản ứng phó sự cố), được giải nén cùng lúc.

## 3. Cách 1: dùng với Claude Code

Mở Claude Code trên máy cần quét và nói, ví dụ:

- "quét sâu máy này"
- "kiểm tra máy có dính mã độc không"
- "máy tôi có điểm yếu bảo mật gì"

Claude sẽ:
1. Ghi giờ bắt đầu, tên máy, tài khoản và quyền admin.
2. Chạy script ở chế độ nền.
3. Phân loại từng phát hiện: lành tính đã biết, cần xác nhận, hoặc đáng ngờ.
4. Tra phiên bản phần mềm trên mạng. Chỉ gửi tên và phiên bản phần mềm.
5. Hỏi bạn **một** câu để xác nhận, ví dụ phần mềm điều khiển từ xa có phải bạn tự cài không.
6. Đưa lệnh để bạn tự chạy bằng admin nếu cần.
7. Viết báo cáo vào `Documents\BaoCao-ATTT\<tên máy>-quet-sau-<ngày>.html`.

Claude **không tự sửa** gì trên máy. Mọi thay đổi chỉ là khuyến nghị và bạn quyết định.

## 4. Cách 2: tự chạy script

Mở **PowerShell bằng Run as administrator**, rồi chạy:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\windows-deep-scan\scripts\Invoke-DeepScan.ps1" -DefenderScan Quick
```

Mất khoảng 5–15 phút. Dòng cuối in ra:

```
DONE findings=42 (Khẩn 0, Cao 7, TB 16, Thấp 14) dấu hiệu=1 chưa kiểm=12
REPORT: C:\Users\<bạn>\Documents\DeepScan-<MÁY>-<thời gian>\report.html
```

Mở `report.html` bằng trình duyệt.

`report.html` tự sinh là danh sách **thô**. Script cố ý báo rộng để không bỏ sót, nên sẽ có mục lành tính.
Đối chiếu với `references\phan-loai.md` trước khi kết luận. Muốn có báo cáo đã lọc thì mang thư mục kết quả
về máy có Claude và nói: *"đọc kết quả quét trong thư mục `<đường dẫn>` và viết báo cáo"*.

## 5. Tham số

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `-OutDir <thư mục>` | `Documents\DeepScan-<máy>-<thời gian>` | Nơi lưu kết quả |
| `-Days <số>` | `30` | Nhìn lại bao nhiêu ngày (event log, file mới) |
| `-DefenderScan` | `Quick` | `None` / `Quick` (~3 phút) / `Custom` / `Full` (vài giờ) |
| `-CustomScanPaths a,b` | Downloads, Desktop, Documents, AppData\Roaming, AppData\Local\Temp, AppData\Local\Programs, Public, ProgramData | Thư mục cho `Custom` |
| `-SecretRoots a,b` | Desktop, Documents, Downloads | Nơi tìm file `.env`, khoá, chứng chỉ |
| `-SecretDepth <số>` | `4` | Độ sâu khi tìm file bí mật |
| `-FileHuntDepth <số>` | `6` | Độ sâu khi tìm file khả nghi |
| `-SkipSecrets` | | Bỏ phần tìm bí mật |
| `-SkipFileHunt` | | Bỏ phần tìm file (nhanh hơn trên máy nhiều file) |
| `-SkipFirewallMap` | | Bỏ đối chiếu tường lửa |

### Ví dụ

```powershell
# Máy chủ đang phục vụ: nhẹ nhất, không quét Defender
.\Invoke-DeepScan.ps1 -DefenderScan None

# Đang điều tra sự cố: Defender chỉ báo, KHÔNG tự cách ly, để giữ bằng chứng
.\Invoke-DeepScan.ps1 -DefenderScan Custom -Days 90

# Máy dev: tìm cả file .env và khoá trong thư mục code
.\Invoke-DeepScan.ps1 -SecretRoots D:\Code,D:\Projects -SecretDepth 6

# Quét toàn bộ ổ đĩa, nên chạy ngoài giờ
.\Invoke-DeepScan.ps1 -DefenderScan Full
```

(Chạy `.\Invoke-DeepScan.ps1` từ trong thư mục `scripts`. Nếu bị chặn, dùng dạng `powershell -ExecutionPolicy Bypass -File ...` ở mục 4.)

## 6. Script kiểm những gì

| Mã | Hạng mục | Cần admin? |
|---|---|---|
| S01 | Hệ thống: OS, build, vai trò, domain | |
| S02 | Phiên đăng nhập, RDP | |
| S03 | Tiến trình: chữ ký, chạy từ Temp, PowerShell mã hoá, LOLBin, web/Office sinh shell, tunnel, công cụ tấn công | |
| S04 | Kết nối ra ngoài, cổng đang nghe, đối chiếu tường lửa Public | |
| S05 | Service: chưa ký, mồ côi, đường dẫn thiếu ngoặc, user ghi được | |
| S06 | Sự kiện: service mới, xoá log, Defender phát hiện/bị tắt/thêm loại trừ, PowerShell đáng ngờ | |
| S07 | Tác vụ hẹn giờ, kể cả tác vụ đội lốt Microsoft | |
| S08 | Bám trụ: Run, Startup, Winlogon, IFEO, LSA, WMI, COM hijack, BITS, profile PowerShell, add-in Office… | |
| S09 | Tài khoản, nhóm Administrators, chính sách mật khẩu | |
| S10 | Defender: trạng thái, lịch sử mối đe doạ | loại trừ: có |
| S11 | Cấu hình: UAC, LSA, WDigest, HVCI, SMB, RDP, LLMNR, NetBIOS, BitLocker, tường lửa | |
| S12 | Bản vá và tuổi bản vá | |
| S13 | Phần mềm và các phiên bản đã biết có lỗi | |
| S14 | Runtime (Node, Java…), thư mục PATH ghi được | |
| S15 | File khả nghi, đuôi ransomware, file nén lớn, dump mật khẩu | một phần |
| S16 | Tiện ích trình duyệt (Chrome, Edge, Brave, Opera, Vivaldi, Cốc Cốc, Firefox) | |
| S17 | hosts, proxy, DNS, chứng chỉ gốc lạ, Wi-Fi | |
| S18 | Cổng gỡ lỗi, Docker API, WSL, SSH, WinRM | |
| S19 | Bí mật: chỉ **đếm**, không đọc hay in giá trị | |
| S20 | Lịch sử chạy chương trình (UserAssist) | |
| S21 | Log Security, Prefetch, Secure Boot, auditpol | **có** |
| S22 | Defender scan | |

## 7. Kết quả

```
DeepScan-<MÁY>-<thời gian>\
├── report.html      Báo cáo tự sinh (mở bằng trình duyệt)
├── findings.json    Các phát hiện, sắp theo mức
├── unchecked.json   Những gì chưa kiểm được và lý do
├── actions.log      Nhật ký thao tác, có giờ
└── raw\Sxx_*.json   Dữ liệu chi tiết từng hạng mục
```

Mức độ: **Khẩn**, **Cao**, **Trung bình**, **Thấp**, **Thông tin**. Mục có nhãn *dấu hiệu* là nghi mã độc hoặc
xâm nhập; các mục còn lại là điểm yếu cấu hình.

Kết luận tự động:
- **Nghi bị xâm nhập nghiêm trọng:** có dấu hiệu mức Khẩn.
- **Có dấu hiệu đáng ngờ:** có dấu hiệu mức Cao.
- **Chưa thấy dấu hiệu:** không có dấu hiệu nào. Vẫn đọc `unchecked.json`: chưa kiểm được không có nghĩa là sạch.

## 8. Script cam kết KHÔNG làm

- Không sửa registry, service, tác vụ, tường lửa hay policy.
- Không dừng tiến trình, không xoá hay di chuyển file. Với `-DefenderScan Quick/Full`, Defender có thể tự cách ly theo chính sách sẵn có; dùng `Custom` nếu cần giữ nguyên.
- Không gửi dữ liệu ra ngoài, không cần Internet.
- Không in mật khẩu, token hay khoá. Dòng lệnh được che trước khi lưu.
- Không xoá log, không tắt Defender.

Thứ duy nhất được tạo trên máy là thư mục kết quả.

## 9. Lưu ý an toàn

- Chỉ quét máy bạn **sở hữu hoặc được giao quản trị**. Với máy chủ công ty, báo người phụ trách trước.
- Thư mục kết quả liệt kê điểm yếu của máy, là **thông tin nhạy cảm**. Đừng gửi lên nhóm chat hay đăng lên mạng.
- Nhiều máy trong một cụm thì quét **lần lượt**, không chạy cùng lúc.
- Thấy dấu hiệu mức Khẩn thì **đừng tự xoá gì**. Báo người phụ trách và làm theo skill `ir-windows`.

## 10. Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| `cannot be loaded because running scripts is disabled` | Dùng dạng `powershell -ExecutionPolicy Bypass -File ...` |
| `is not digitally signed` / bị chặn | Chạy `Unblock-File` (mục 2) |
| Chữ tiếng Việt bị vỡ | File `.ps1` mất BOM. Lưu lại dạng UTF-8 with BOM |
| Chạy quá lâu | Thêm `-SkipFileHunt` hoặc giảm `-FileHuntDepth` |
| Nhiều mục trong `unchecked.json` ghi "Cần quyền admin" | Chạy lại bằng Run as administrator |
| Lỗi Constrained Language Mode / AppLocker | Chạy lệnh thủ công theo mục 2 của `SKILL.md` |
| Một hạng mục báo `ERROR:` trong `raw\` | Các hạng mục khác vẫn chạy. Gửi dòng lỗi để sửa script |

## 11. Cấu trúc thư mục

```
windows-deep-scan\
├── README.md                  File này
├── SKILL.md                   Hướng dẫn cho Claude: quy tắc và quy trình 7 bước
├── scripts\
│   └── Invoke-DeepScan.ps1    Script quét
└── references\
    ├── phan-loai.md           Lành tính đã biết / cờ đỏ / xếp mức / bẫy kỹ thuật
    └── bao-cao.md             Khung báo cáo HTML cuối
```

Muốn mở rộng script (thêm hạng mục, thêm ngưỡng phiên bản), xem mục 3 của `SKILL.md`.
