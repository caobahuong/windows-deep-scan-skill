---
name: windows-deep-scan
description: Quét thật sâu, chỉ đọc, một máy Windows (máy trạm hoặc máy chủ của chính người dùng/công ty) để tìm mã độc, dấu hiệu xâm nhập, bám trụ, lộ bí mật và điểm yếu cấu hình/phần mềm, rồi viết báo cáo HTML tổng hợp đã phân loại. Dùng khi người dùng nói "quét sâu", "quét thật sâu", "kiểm tra máy có dính mã độc không", "máy có điểm yếu gì", "rà soát bảo mật máy", "deep scan", "health check bảo mật Windows", "audit máy Windows", hoặc muốn báo cáo HTML về an toàn của một máy. Đi kèm script PowerShell Invoke-DeepScan.ps1 tự gom bằng chứng (22 hạng mục) và tự sinh report.html. Tuân theo kịch bản ir-windows: mặc định chỉ đọc, mọi thay đổi cần người duyệt.
---

# Quét sâu máy Windows: mã độc, xâm nhập, điểm yếu

Skill này đóng gói quy trình đã dùng thật để quét một máy Windows từ nông tới rất sâu và viết báo cáo
HTML. Gồm:

- `scripts/Invoke-DeepScan.ps1`: script **chỉ đọc**, chạy được không cần admin, tự nâng phạm vi khi chạy bằng admin. Kết quả là thư mục chứa `raw\*.json`, `findings.json`, `unchecked.json`, `actions.log`, `report.html`.
- `references/phan-loai.md`: danh mục **lành tính đã biết**, **cần xác nhận**, **cờ đỏ**, quy tắc xếp mức, và các bẫy kỹ thuật đã gặp. **Đọc file này trước khi phân loại.**
- `references/bao-cao.md`: cấu trúc bắt buộc của báo cáo HTML cuối cùng.

Mang sang máy khác: chép nguyên thư mục `windows-deep-scan` vào `%USERPROFILE%\.claude\skills\`.
Nếu máy đó có skill `ir-windows` (kịch bản ứng phó sự cố) thì nạp kèm. Không có thì các quy tắc
cốt lõi dưới đây vẫn đủ.

---

## 0. Quy tắc bắt buộc (không có ngoại lệ)

1. **Phạm vi:** chỉ quét máy người dùng sở hữu hoặc được giao quản trị. Máy chủ của công ty phải
   có người duyệt (chỉ huy sự cố/quản trị viên) xác định rõ. Không quét máy khách hàng, đối tác,
   hay dải mạng của người khác. Không quét mạng (nmap, ping sweep) trừ khi người duyệt yêu cầu đúng dải đó.
2. **Mặc định chỉ đọc.** Không đổi registry, service, tác vụ, firewall, policy; không dừng tiến trình;
   không xoá/di chuyển/cách ly file; không cài phần mềm; không khởi động lại. Mọi việc đó cần người duyệt
   đồng ý **cho đúng việc đó, đúng máy đó**, kèm sao lưu và cách hoàn tác viết sẵn.
3. **Không bao giờ:** chạy, mở, giải nén file nghi độc; tải file từ IP/tên miền đáng ngờ; kết nối tới
   hạ tầng kẻ tấn công; chạy lại exploit/PoC để "thử"; xoá log (`wevtutil cl`); tắt Defender; thử lại
   khi đăng nhập bị từ chối; tải file nghi độc lên VirusTotal (chỉ tra **hash**).
4. **Không in bí mật:** không đưa vào chat, báo cáo hay log: mật khẩu, token, khoá, chuỗi kết nối,
   nội dung file cấu hình, nội dung script/payload, nội dung lịch sử lệnh. Chỉ ghi **tên** và **số lượng**.
   Script đã che sẵn dòng lệnh (`Protect-Secret`). Khi tự chạy lệnh thêm, giữ đúng quy tắc này.
5. **Giờ thật:** mọi mốc giờ lấy từ đồng hồ máy (`Get-Date`, `actions.log`), không ước lượng.
6. **Trung thực:** tách "đã kiểm thấy" và "suy đoán". Chưa kiểm được thì ghi "chưa kiểm được", không ghi "sạch".
7. **Có cờ đỏ thì dừng:** gặp dấu hiệu mức Khẩn (xem `references/phan-loai.md` mục 3) thì dừng quét thêm,
   báo người duyệt ngay kèm bằng chứng, đề xuất cách ly. Không tự hoàn tác thao tác lạ: có thể là đồng nghiệp.
8. **Quyền riêng tư khi tra cứu online:** chỉ gửi **tên phần mềm + phiên bản** lên công cụ tìm kiếm.
   Không gửi hostname, tên người dùng, IP, đường dẫn, hash file của người dùng lên dịch vụ nào trừ khi họ đồng ý.

---

## 1. Quy trình

Dùng task list (update_plan) với các bước dưới đây. Mỗi bước nói một dòng ngắn với người dùng khi bắt đầu.

### Bước 1: Tiếp nhận và xác định phạm vi

- Xác định máy cần quét. Mặc định là máy đang chạy Claude Code. Máy khác (máy chủ, máy đồng nghiệp)
  phải có người dùng xác nhận đó là máy họ quản trị.
- Ghi giờ bắt đầu, hostname, user, có admin hay không:
  ```powershell
  Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"; hostname; whoami; ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  ```
- Máy chủ đang phục vụ: tránh giờ cao điểm. Cụm nhiều máy: mỗi lần một máy. Dùng `-DefenderScan None`
  hoặc `Custom` trên thư mục cụ thể, không chạy Full Scan giữa ngày.

### Bước 2: Chạy script (chạy nền, có thể mất 3–20 phút)

Đường dẫn script là `<thư mục skill>\scripts\Invoke-DeepScan.ps1`. Chạy bằng PowerShell với `run_in_background: true`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill>\scripts\Invoke-DeepScan.ps1" -Days 30 -DefenderScan Quick
```

Tham số:

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `-OutDir` | `Documents\DeepScan-<host>-<thời gian>` | Thư mục kết quả |
| `-Days` | 30 | Nhìn lại bao nhiêu ngày (event log, file mới, tài khoản) |
| `-DefenderScan` | `Quick` | `None` / `Quick` (~3 phút) / `Custom` (thư mục hay bị thả mã độc, **-DisableRemediation**: chỉ báo, giữ bằng chứng) / `Full` (vài giờ) |
| `-CustomScanPaths` | Downloads, Desktop, Documents, AppData\Roaming, Temp, Programs, Public, ProgramData | Thư mục cho `Custom` |
| `-SecretRoots` | Desktop, Documents, Downloads | Gốc dò file bí mật (.env, khoá, chứng chỉ). Thêm thư mục code nếu muốn: `-SecretRoots D:\Code,D:\Data` |
| `-SecretDepth` / `-FileHuntDepth` | 4 / 6 | Độ sâu đệ quy (có cắt tỉa node_modules, .git, .venv, build…) |
| `-SkipSecrets`, `-SkipFileHunt`, `-SkipFirewallMap` | tắt | Bỏ phần chậm khi máy rất lớn |

Chọn Defender scan:
- Sự cố đang điều tra (cần giữ bằng chứng): `Custom`, vì Quick/Full có thể tự cách ly file theo chính sách Defender.
- Kiểm tra sức khoẻ thường kỳ: `Quick`.
- Người dùng yêu cầu "quét thật sâu" và chấp nhận mất vài giờ: `Full`, chạy riêng ngoài giờ.

Trong lúc chờ script, làm Bước 4 (tra phiên bản) nếu đã biết danh sách phần mềm, hoặc đọc `references/phan-loai.md`.
Không poll file output. Chờ thông báo hoàn tất.

**22 hạng mục script thu thập** (mỗi hạng mục một file `raw\Sxx_*.json`):

| Mã | Hạng mục | Nội dung chính |
|---|---|---|
| S01 | Hệ thống | OS, build, vai trò (máy chủ/DC), domain, lần khởi động |
| S02 | Phiên đăng nhập | `query user`, phiên RDP |
| S03 | Tiến trình | Đường dẫn, cha/con, chữ ký, dòng lệnh đã che; cờ: chạy từ Temp, PowerShell -enc, LOLBin, app web/Office sinh shell, tunnel, remote tool, tên công cụ tấn công |
| S04 | Mạng | Kết nối ra IP public theo tiến trình, cổng nghe kèm rule tường lửa Public, UDP |
| S05 | Service | Chữ ký, đường dẫn ngoài chuẩn, mồ côi, thiếu ngoặc kép, user thường ghi được file service |
| S06 | Sự kiện (không cần admin) | 7045 (service mới, mẫu PsExec), 104 (xoá log), Defender 1116/1117/1008/5001/5007 (loại trừ), PowerShell 4104 Warning, TaskScheduler 106 |
| S07 | Tác vụ hẹn giờ | Cả tác vụ đội lốt `\Microsoft\`, file từ Temp, LOLBin, chưa ký |
| S08 | Bám trụ | Run/RunOnce/Policies, Startup (giải lnk), Winlogon, IFEO, SilentProcessExit, AppInit, AppCert, gói LSA, netsh helper, print monitor, BootExecute, ServiceDll, Active Setup, WMI, COM hijack HKCU, PowerShell profile, add-in Office, BITS |
| S09 | Tài khoản | User, Administrators, Remote Desktop Users, Guest, mật khẩu không bắt buộc, chính sách mật khẩu/khoá |
| S10 | Defender/AV | Trạng thái, Tamper, loại trừ (admin), lịch sử mối đe doạ, `IsActive`/`DidThreatExecute`, AV khác |
| S11 | Cấu hình bảo mật | UAC, LSA PPL, WDigest, VBS/HVCI, driver blocklist, SAC, SmartScreen, RDP/NLA, SMB1/signing, share, WinRM, AlwaysInstallElevated, AutoLogon, PSv2, logging, LLMNR, NetBIOS, BitLocker, firewall profile, số rule Public |
| S12 | Bản vá | Hotfix, lịch sử Windows Update, tuổi bản vá, chờ khởi động lại |
| S13 | Phần mềm | Toàn bộ danh sách cài đặt, ngưỡng phiên bản đã biết (WinRAR, 7-Zip, PuTTY, WinSCP, FileZilla, Notepad++, Python, OpenVPN, VMware, Docker), danh sách bề mặt tấn công cần tra online |
| S14 | Runtime & PATH | Node/Java/Python… trong PATH, thư mục PATH user ghi được (và đứng trước System32) |
| S15 | Săn file | File thực thi/script mới N ngày ở chỗ hay bị thả, file chưa ký, file ở gốc AppData/ProgramData/C:\, đuôi kép, đuôi/thư ransomware, file nén lớn chờ đẩy ra ngoài, dump LSASS/SAM/NTDS/ticket |
| S16 | Trình duyệt | Tiện ích Chrome/Edge/Brave/Opera/Vivaldi/Cốc Cốc/Firefox, tên thật, quyền rộng, cài ngoài store |
| S17 | Tin cậy mạng | hosts (chuyển hướng tên miền nhạy cảm), proxy/PAC/WinHTTP, DNS/DoH/NRPT, chứng chỉ gốc ngoài danh sách Microsoft, DNS cache tên miền hay bị lạm dụng, Wi-Fi mở |
| S18 | Bề mặt tấn công | Cổng DevTools/inspector 9222–9229, Docker API 2375, WSL, sshd + authorized_keys, WinRM listener, Hyper-V |
| S19 | Bí mật (không in giá trị) | Khoá SSH không passphrase, file credential có mẫu dạng rõ (docker, maven, npm, pgpass, rclone, FileZilla…), git store, số mục cmdkey, tên biến môi trường bí mật, đếm mẫu trong lịch sử PowerShell, đếm file .env/khoá/chứng chỉ |
| S20 | UserAssist | Chương trình từng chạy (ROT13), từ Temp/Downloads, trùng tên công cụ tấn công |
| S21 | Cần admin | 4625 theo IP nguồn, 4624 kiểu 3/10 từ IP lạ/public, 4648, 1102/4719/4720/4732/4697/4698…, 4688 đáng ngờ, Prefetch, Secure Boot, BitLocker, auditpol, Run key mọi user, XML tác vụ mới |
| S22 | Defender scan | Quick/Custom/Full và phát hiện của lần quét |

### Bước 3: Đọc và phân loại kết quả

1. Đọc dòng cuối output (`REPORT:`, `OUTDIR:`, số phát hiện). Đọc `findings.json` (đã sắp theo mức) và `unchecked.json`.
   Khi cần chi tiết, đọc `raw\Sxx_*.json` tương ứng bằng Read/Grep, không cat cả file lớn vào ngữ cảnh.
2. Với **mỗi** phát hiện, phân loại theo `references/phan-loai.md`:
   - **Lành tính đã biết:** khớp đủ điều kiện → ghi vào báo cáo như "đã kiểm, lành tính", kèm lý do.
   - **Cần xác nhận:** gom tất cả vào **một** câu hỏi cho người dùng (AskUserQuestion hoặc câu hỏi cuối tin nhắn), nêu tên từng mục.
   - **Đáng ngờ / cờ đỏ:** dừng, báo ngay (Quy tắc 7).
3. Kiểm tra chéo những gì script không tự kết luận được:
   - Cổng nghe `0.0.0.0` có rule Public: xác định đó là app gì, có cần nghe ra ngoài không.
   - Phát hiện của Defender: đường dẫn thuộc dự án của người dùng hay chỗ lạ.
   - Tiến trình/file chưa ký ở chỗ lạ: lấy `Get-FileHash -Algorithm SHA256`, **không** mở file.
     Có thể đề nghị người dùng tự tra hash trên VirusTotal (không tự gửi nếu chưa được đồng ý).
4. Script cờ rộng hơn cần thiết là có chủ ý. Đừng chép nguyên `findings.json` vào báo cáo: chỉ đưa những gì đã phân loại.

### Bước 4: Đối chiếu phiên bản phần mềm online

Lấy danh sách từ `raw\S13_PhanMem.json` → `AttackSurface` và `ExeVersions`, cùng runtime trong S14.
Ưu tiên: trình duyệt, trình giải nén, PDF, VPN, điều khiển từ xa, ảo hoá/Docker, Office, Java/Node/Python, SSH/FTP client.

- Dùng WebSearch `mode: "standard"`, gửi **song song** nhiều truy vấn trong một lượt. Mẫu truy vấn:
  `"<Tên phần mềm> <phiên bản> vulnerability CVE <năm hiện tại> latest version"`.
- Chỉ gửi tên + phiên bản. Không gửi gì khác.
- Ghi lại: bản mới nhất thấy được, CVE quan trọng và bản vá, nguồn (URL). Nguồn mâu thuẫn thì ghi rõ
  "cần xác nhận trên trang chính thức".
- Trình duyệt tự cập nhật (Chrome/Edge) mà phiên bản cũ hơn vài tuần nghĩa là cập nhật đang hỏng: tự nó đã là phát hiện.
- Firefox có tác vụ "Background Update" nhưng phiên bản cũ nhiều tháng → cập nhật hỏng (Cao).

### Bước 5: Phần cần quyền admin

Nếu script chạy không có admin, `unchecked.json` sẽ liệt kê log Security, loại trừ Defender, Prefetch, Secure Boot…
Đưa cho người dùng **một** lệnh để họ tự chạy trong PowerShell "Run as administrator" (trợ lý không tự nâng quyền,
không bấm hộp UAC thay người dùng):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill>\scripts\Invoke-DeepScan.ps1" -DefenderScan None -OutDir "$env:USERPROFILE\Documents\DeepScan-admin"
```

Sau khi họ báo xong, đọc `findings.json` của thư mục đó và gộp vào phân loại. Họ không muốn chạy thì
giữ các mục đó ở phần "Chưa kiểm được".

### Bước 6: Viết báo cáo HTML cuối cùng

Theo `references/bao-cao.md`. Tóm tắt:
- File tự chứa, tiếng Việt, lưu ở `%USERPROFILE%\Documents\BaoCao-ATTT\<host>-quet-sau-<ngày>.html`.
- Có đủ: phạm vi, kết luận, số liệu, việc nên làm theo ưu tiên, điểm yếu Cao/TB/Thấp (bằng chứng, khuyến nghị, cách hoàn tác),
  bảng kiểm mã độc (kể cả mục sạch), cấu hình đã ổn, bảng phiên bản, chưa kiểm được (kèm lệnh admin),
  nhật ký thao tác, nguồn tham khảo.
- Gửi file bằng SendUserFile (`display: "render"`). **Không publish** lên artifact/web.
- Nếu đã có bản nháp báo cáo, và tác vụ nền (Defender scan, dò bí mật) xong sau đó, cập nhật lại các ô "đang chờ".

### Bước 7: Trả lời người dùng

Ngắn gọn, tiếng Việt:
- Kết luận một câu, kèm phạm vi chưa kiểm.
- Ba mục ưu tiên cao nhất.
- Đường dẫn báo cáo.
- Một câu hỏi duy nhất nếu cần họ quyết định (ví dụ: "Bạn muốn tôi soạn lệnh khắc phục cho 3 mục mức Cao không?").
  Soạn lệnh khắc phục thì kèm sao lưu và hoàn tác, và người dùng tự chạy, hoặc trợ lý chạy sau khi được đồng ý rõ ràng cho từng lệnh.

---

## 2. Khi không chạy được script

Ví dụ: Constrained Language Mode, AppLocker chặn, máy quá cũ (PowerShell < 5.1). Chạy thủ công các lệnh chỉ đọc
theo từng hạng mục ở bảng trên, ưu tiên theo thứ tự:

1. Tiến trình + kết nối: `Get-CimInstance Win32_Process`, `Get-NetTCPConnection` (hoặc `netstat -ano`).
2. Service + 7045, tác vụ (`schtasks /query /fo csv /v`), Run keys, Startup, WMI subscription.
3. Defender: `Get-MpComputerStatus`, sự kiện 1116/1117/5001/5007.
4. Tài khoản + Administrators.
5. Cấu hình bảo mật (UAC, LSA, SMB1, RDP), bản vá, phần mềm (Uninstall keys).

Tuân thủ các bẫy kỹ thuật trong `references/phan-loai.md` mục 5: tên hàm Verb-Noun, không dùng `$args`,
bọc `-join` trong ngoặc, lưu .ps1 có BOM.

---

## 3. Mở rộng script

- Thêm hạng mục: viết một khối `Invoke-Section 'Sxx_Ten' { ... }` trả về đối tượng đơn giản
  (pscustomobject/mảng). Gọi `Add-Finding <Critical|High|Medium|Low|Info> '<Nhóm>' '<Tiêu đề>' '<Bằng chứng>' '<Khuyến nghị>' [-Indicator] [-Confidence '...']`.
  Dùng `-Indicator` chỉ cho dấu hiệu xâm nhập/mã độc (ảnh hưởng tới kết luận tự động), không cho điểm yếu cấu hình.
- Thêm ngưỡng phiên bản: thêm một dòng vào `$rules` trong S13 với `Rx`, `Min`, `Sev`, `Why`. Chỉ thêm khi có CVE đã biết chắc.
- Thêm mẫu tên: sửa `$script:RemoteRx`, `$script:TunnelRx`, `$script:HackToolRx`, `$script:AbusedDomainRx`.
- Sau khi sửa: kiểm cú pháp bằng
  `[System.Management.Automation.Language.Parser]::ParseFile('<file>',[ref]$null,[ref]$e); $e`,
  rồi lưu lại dạng **UTF-8 có BOM**.
