# Phân loại phát hiện: lành tính đã biết và cờ đỏ

Script đánh dấu rất rộng để không bỏ sót. Mỗi phát hiện phải được phân loại thành một trong ba loại:
**lành tính đã biết**, **cần người dùng xác nhận**, hoặc **đáng ngờ**. File này là kinh nghiệm thực tế
từ các lần quét. Lành tính "đã biết" vẫn phải khớp đủ điều kiện (đúng đường dẫn, đúng chữ ký), không chỉ khớp tên.

## 1. Lành tính đã biết (đừng báo là mã độc)

| Thấy gì | Vì sao lành tính | Điều kiện phải khớp |
|---|---|---|
| File `.exe` chưa ký trong `C:\ProgramData\chocolatey\bin\` | Shim của Chocolatey (cùng kích thước ~390 KB) | Nằm đúng `chocolatey\bin`, tên trùng gói đã cài |
| `uv\tools\*\Scripts\*.exe`, `Python3xx\Scripts\*.exe` chưa ký, ~47–108 KB | Launcher của pip/uv cho từng gói | Tên trùng tên lệnh của gói Python |
| `*.dll` chưa ký trong `...\.tmp\jna-*\jna*.dll` | Thư viện JNA do Java giải nén tạm | Có tiến trình Java/IDE/jdtls |
| `go-build\..\*.exe` chưa ký | Bản build tạm của Go | Người dùng là dev Go |
| App trong `C:\Program Files\WindowsApps\...` báo `NotSigned` | Gói MSIX ký bằng catalog, Authenticode từng file không có | Đường dẫn nằm trong WindowsApps |
| App Electron dev (Antigravity, Orca, Cursor, OpenCode, Hermes…) chưa ký trong `AppData\Local\Programs` | Nhiều app dev không ký | Người dùng xác nhận đã cài; có lối tắt Start Menu |
| Hàng chục mục COM HKCU trỏ tới `Kingsoft\WPS Office\...` (kể cả bản cũ đã gỡ, đường dẫn 8.3 `WPSOFF~1`) | WPS chiếm CLSID của Microsoft Office để mở file Office | Toàn bộ đường dẫn thuộc Kingsoft, các CLSID là `0002xxxx-0000-0000-C000-000000000046` |
| COM HKCU của PowerToys, Teams add-in, Python `pyshellext`, Discord, VS Code, Chrome/Edge `platform_experience_helper` | Shell extension và toast activator | Chữ ký Valid của đúng hãng |
| Service `Claude` (`cowork-svc.exe`) cài lại mỗi lần cập nhật (7045) | Ứng dụng Claude desktop | Đường dẫn `WindowsApps\Claude_...` |
| Service `ChatGPT` (`codex-windows-sandbox-service.exe`) và tài khoản `CodexSandboxOffline`/`CodexSandboxOnline` | Sandbox của OpenAI Codex | Đường dẫn `WindowsApps\OpenAI.Codex_...` |
| Service `Google Updater (Internal) Service <phiên bản>` xuất hiện đều đặn | Bộ cập nhật Chrome | `Program Files (x86)\Google\GoogleUpdater\` |
| Driver `KslD` (`system32\drivers\wd\KslD.sys`) cài lại | Thành phần của Defender | Đường dẫn `drivers\wd\` |
| WMI consumer `SCM Event Log Consumer` / filter `SCM Event Log Filter` | Mặc định của Windows | Đúng tên, class `NTEventLogEventConsumer` |
| ServiceDll `AzureAttestService` ngoài System32 | Dịch vụ Microsoft | Chữ ký `Valid:Microsoft` |
| Chứng chỉ gốc `DST Root CA X3` hết hạn 2021 | Gốc cũ của Let's Encrypt | Đã hết hạn |
| hosts có `host.docker.internal`, `gateway.docker.internal`, `kubernetes.docker.internal`, `*.test` | Docker Desktop, môi trường dev | Trỏ về IP LAN/127.0.0.1 |
| DNS `127.0.2.2`, `127.0.2.3` | Cloudflare WARP | Có adapter CloudflareWARP |
| Cổng `0.0.0.0:902/912` (`vmware-authd`) | VMware Workstation | File ký Broadcom/VMware |
| Cổng `127.0.0.1:6379` (`wslrelay`), `8787/8788` (`com.docker.backend`) | WSL/Docker | Chỉ nghe loopback |
| `UDP 0.0.0.0:53` của `svchost` | Internet Connection Sharing / Hyper-V NAT | Có Hyper-V/WSL/Docker |
| Defender 1116/1117 trên file trong thư mục dự án `poc`, `exploit`, `pentest`, `ctf` của chính người dùng | PoC nghiên cứu | Người dùng xác nhận là dự án của họ; Action = Quarantine thành công |
| PowerShell 4104 mức Warning có Path là script cài đặt/công cụ dev (Chocolatey, VS Code, oh-my-posh, conda) | PowerShell tự gắn cờ chuỗi như `FromBase64String` | Path trỏ tới thư mục của công cụ đã biết |
| `LolbinRx` khớp `rundll32`/`msiexec` không tham số đáng ngờ | Script chỉ cờ khi tham số khớp mẫu | — |
| Tiện ích trình duyệt `FromStore=False` với ID `nmmhkkegccagdldgiimedpiccmgmieda` (CWS Payments), `ghbmnnjooekpmoecnnnilnnbdlolhkhi` (Docs Offline), `mhjfbmdgcfjbbpaeojofohoefgiehjai` (PDF Viewer) | Tiện ích cài sẵn của Chrome | Đúng ID |
| `UniKeyNT.exe` ở gốc `C:\` | Bộ gõ tiếng Việt, ký "PHAM KIM LONG" | Chữ ký Valid |
| Rule tường lửa Public cho IDE JetBrains, java.exe, Postman, Docker, MobaXterm, k6 | Windows hỏi "Allow access" khi app mở cổng lần đầu, user bấm Allow | Không phải dấu hiệu, nhưng VẪN là điểm yếu cấu hình (mục Trung bình) |
| PowerShell `-ExecutionPolicy Bypass -Command "$__claudeCodeScript…"` có cha là `claude.exe`/`codex.exe`/IDE | Chính trợ lý AI hoặc terminal IDE đang chạy lệnh (kể cả lần quét này) | Chuỗi cha khớp công cụ đã biết. Script tự hạ xuống Thấp |
| Tác vụ `\Microsoft\Windows\...` chạy `MpCmdRun.exe` trong `ProgramData\Microsoft\Windows Defender\Platform\` | Tác vụ Defender chuẩn | Chữ ký Valid Microsoft |
| Tác vụ `\Microsoft\Windows\...` trỏ tới file không có (`BthUdTask.exe`, `wmpnscfg.exe`) | Tính năng tuỳ chọn chưa cài | Script ghi mức Thông tin |
| `\GoogleUserPEH\RunPlatformExperienceHelper*` | Tác vụ của Chrome | Đường dẫn trong thư mục Google |
| Tiện ích Firefox `app-builtin-addons` (New Tab, Form Autofill, Picture-In-Picture…) | Có sẵn trong Firefox | Script chỉ xét tiện ích do user cài |
| Chứng chỉ gốc DigiCert/GlobalSign/Sectigo… nằm ngoài AuthRoot cache | Windows tải gốc theo nhu cầu, cache chưa đủ | Tên CA nổi tiếng |
| Kết nối Chrome/GitHub Desktop tới IP Việt Nam cổng 7990/8080 | Thường là Bitbucket/Jenkins/GitLab nội bộ công ty | Người dùng xác nhận là máy chủ công ty |
| Chrome nghe `127.0.0.1:9222` | Công cụ tự động hoá trình duyệt (Playwright, browser-use, trợ lý AI) | Người dùng xác nhận; vẫn là điểm yếu (Trung bình) |

## 2. Cần người dùng xác nhận (hỏi một câu, gom nhiều mục)

- Phần mềm điều khiển từ xa: UltraViewer, DeskIn, AnyDesk, TeamViewer, RustDesk, ToDesk, Tailscale, ZeroTier.
  Người dùng tự cài thì hạ xuống Thông tin (vẫn khuyến nghị đặt mật khẩu mạnh).
- Proxy/PAC, chứng chỉ gốc lạ (Fiddler, Burp, mitmproxy, proxy công ty).
- Loại trừ Defender, khoá SSH trong `authorized_keys`, thành viên nhóm Administrators/Remote Desktop Users.
- Tên miền tunnel/paste/IP-check trong DNS cache (dev hay dùng `raw.githubusercontent.com`, `ngrok`).
- Tác vụ hẹn giờ/service chưa ký của phần mềm ít người biết.
- Lệnh sửa Defender/tạo user trong lịch sử PowerShell.

Cách hỏi: dùng một câu hỏi duy nhất, liệt kê tên từng mục, ví dụ
"UltraViewer, DeskIn và Tailscale có phải bạn tự cài không?". Không hỏi lại câu người dùng đã trả lời.

## 3. Cờ đỏ (báo người duyệt ngay, mức Khẩn/Cao)

- Ứng dụng web hoặc Office (`w3wp`, `sqlservr`, `winword`, `excel`, `outlook`, `php-cgi`, `tomcat`…) sinh `cmd`, `powershell`, `whoami`, `net`, `certutil`, `bitsadmin`, `rundll32`.
- Tiến trình hoặc file chạy từ `Temp`, `Users\Public`, `ProgramData\<file>.exe`, `AppData\<file>.exe`, `$Recycle.Bin`, `PerfLogs`, mà chưa ký.
- PowerShell chạy với `-enc <base64 dài>`, `DownloadString`, `IEX`, `-w hidden`.
- Service mới (7045) có ImagePath chứa `cmd /c`, `powershell`, `\\127.0.0.1\ADMIN$`, `%COMSPEC%`, `echo`: mẫu PsExec/Cobalt Strike/Impacket.
- WMI event consumer lạ (CommandLineEventConsumer, ActiveScriptEventConsumer).
- Winlogon Shell khác `explorer.exe`, Userinit khác mặc định, IFEO Debugger trên `sethc.exe`/`utilman.exe`/`osk.exe`, gói LSA lạ.
- Defender: 5001/5010/5012 (bị tắt), 5007 có `Exclusions` (thêm loại trừ), 1008/1118/1119 (xử lý thất bại), `Get-MpThreat` có `IsActive`/`DidThreatExecute`.
- Log bị xoá: System 104, Security 1102.
- File `.dmp` chứa `lsass`, `sam.save`, `system.save`, `ntds.dit`, `.kirbi`: đánh cắp mật khẩu.
- Nhiều file đuôi ransomware hoặc nhiều thư đòi tiền chuộc trong Desktop/Documents.
- File nén lớn mới trong Temp/Public/ProgramData: dữ liệu gom chờ đẩy ra ngoài.
- Công cụ đường hầm (ngrok, cloudflared, frp, chisel, ligolo, gost, plink) mà không ai nhận.
- Đăng nhập RDP hoặc mạng (4624 kiểu 10/3) thành công từ IP public.
- Prefetch có `mimikatz`, `procdump`, `rclone`, `psexec`, `nanodump`, `advanced_ip_scanner`, `netscan` trong khoảng thời gian nghi vấn.
- WDigest `UseLogonCredential=1` được bật gần đây.

Có cờ đỏ thì làm theo kịch bản `ir-windows`: dừng quét thêm, báo người duyệt kèm bằng chứng,
đề xuất cách ly (mục 5.2–5.4). Không tự làm bất cứ thay đổi nào.

## 4. Quy tắc xếp mức điểm yếu (khi không có dấu hiệu xâm nhập)

| Mức | Tiêu chí | Ví dụ |
|---|---|---|
| Cao | Có lỗi đã bị khai thác thật ngoài Internet; hoặc cấu hình mất hẳn một lớp bảo vệ chính; hoặc dịch vụ lộ ra mạng không rõ xác thực | WinRAR < 7.13, 7-Zip < 25.01, trình duyệt cũ vài tháng, UAC `ConsentPromptBehaviorAdmin=0`, BitLocker tắt trên máy xách tay/máy chứa mã nguồn, app nghe `0.0.0.0` có rule Public |
| Trung bình | Lỗi đã vá ở bản mới nhưng cần điều kiện; cấu hình yếu dễ bị lạm dụng khi đã có người vào | VMware/OpenVPN cũ, runtime hết hỗ trợ, nhiều rule tường lửa Public, LLMNR/NetBIOS, PATH ghi được, mật khẩu độ dài 0, cổng gỡ lỗi Chrome |
| Thấp | Thiếu lớp phòng thủ bổ sung, hoặc mục thừa vô hại | Network Protection, ASR, ScriptBlock logging, service mồ côi, PostgreSQL `listen='*'` nhưng `pg_hba` chỉ cho localhost |
| Thông tin | Đúng nhưng không cần làm gì | Chứng chỉ hết hạn, mục COM cũ của WPS |

Máy để bàn cố định trong văn phòng có thể hạ BitLocker xuống Trung bình nếu người dùng muốn,
nhưng ghi rõ lý do.

## 5. Bẫy kỹ thuật đã gặp

- **Alias PowerShell:** đặt tên hàm `R`, `rd`, `sc`, `gc`, `h`, `r`… sẽ bị alias có sẵn chặn (`r` = `Invoke-History`).
  Luôn dùng tên Verb-Noun như `Get-RegVal`.
- **Biến tự động:** đừng đặt biến tên `$args`, `$input`, `$matches`, `$error`, `$host`, `$profile`, `$pid`.
- **`-join` làm tham số:** `Add-Finding ... ($x | Select -First 3) -join ', '` truyền `-join` thành tham số riêng. Bọc thêm ngoặc: `(($x) -join ', ')`.
- **OrderedDictionary với khoá số:** `$od[4720]` lấy theo VỊ TRÍ, không theo khoá. Dùng hashtable thường với khoá chuỗi.
- **Không admin:** "No events were found" khi đọc log Security thực ra thường là thiếu quyền. Ghi vào Chưa kiểm được, không ghi là sạch.
- **`Get-MpPreference` không admin** trả về chuỗi "N/A: Must be an administrator…" trong `ExclusionPath`.
- **`wmic`** không còn trên Windows 11 24H2+/Server 2025: dùng `Get-CimInstance`.
- **`Get-AuthenticodeSignature`** lỗi với app execution alias (`WindowsApps\*.exe` trong `AppData\Local\Microsoft\WindowsApps`) và có thể giữ giá trị cũ nếu không reset biến. Luôn bọc try/catch và cache theo đường dẫn.
- **Che bí mật (`Protect-Secret`):** thứ tự quy tắc quan trọng. Phải che `Bearer <token>` TRƯỚC quy tắc `authorization: <giá trị>`,
  nếu không chỉ chữ "Bearer" bị che còn token lộ nguyên. Các dạng hay bị sót: `mysql -pMậtKhẩu` (dính liền), `ConvertTo-SecureString '…'`,
  `net user <tên> <mật khẩu> /add`. Sửa xong thì thử lại bằng bộ câu mẫu trước khi dùng.
- **Hạ mức PowerShell do AI/IDE chạy:** chỉ hạ khi một tiến trình cha **có chữ ký hợp lệ** khớp tên công cụ. Không hạ chỉ vì dòng lệnh
  có chữ "vscode"/"claude": kẻ tấn công đặt tên đó dễ dàng.
- **`-OutDir` tương đối:** `[IO.File]::WriteAllText` dùng thư mục hiện hành của tiến trình, khác thư mục của PowerShell. Luôn đổi sang đường dẫn tuyệt đối.
- **Quét đệ quy thư mục dự án lớn** (`D:\Code`, `node_modules`) rất lâu, từng vượt 300 giây. Dùng walker có cắt tỉa (`Get-FilesPruned`) và chạy nền.
- **PS 5.1:** không có `?:`, `??`, `&&`. File .ps1 có tiếng Việt phải lưu UTF-8 **có BOM**, nếu không chuỗi bị vỡ.
- **IPv6:** lọc IP public phải loại cả `fe80::`, `fc00::/7`, `::1`, `::ffff:` mapped.
- **Defender scan:** Quick/Full có thể tự cách ly theo chính sách sẵn có. Muốn giữ nguyên bằng chứng: Custom + `-DisableRemediation`.
- **Windows 11 `ProductName`** vẫn ghi "Windows 10": dùng `Win32_OperatingSystem.Caption`.
- **BitLocker không admin:** đọc qua `Shell.Application` → `System.Volume.BitLockerProtection` (1/3/5/6 = bật hoặc đang mã hoá, 2 = tắt).
- **Cửa sổ tìm kiếm phiên bản:** kết quả tìm kiếm hay mâu thuẫn. Luôn ghi "theo kết quả tìm kiếm ngày …, cần xác nhận trên trang chính thức" và dẫn nguồn.
