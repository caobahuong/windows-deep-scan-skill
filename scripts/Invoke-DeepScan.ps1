#requires -Version 5.1
<#
.SYNOPSIS
  Quét sâu CHỈ ĐỌC một máy Windows để tìm dấu hiệu mã độc, xâm nhập, bám trụ và điểm yếu.
  Kết quả: thư mục chứa raw\*.json, findings.json, unchecked.json, actions.log và report.html.

.DESCRIPTION
  - Không đổi cấu hình, không dừng tiến trình, không xoá/di chuyển file, không tải gì từ Internet.
  - Không in ra mật khẩu, token, nội dung script hay payload: dòng lệnh tiến trình được che (Protect-Secret),
    file bí mật chỉ được đếm hoặc ghi tên, lịch sử lệnh chỉ được đếm theo mẫu.
  - Chạy được không cần admin. Chạy bằng "Run as administrator" thì có thêm phần log Security,
    loại trừ Defender, Prefetch, Secure Boot, BitLocker, Windows\Temp.
  - Ngoại lệ duy nhất có thể tác động: Defender scan (-DefenderScan). Quick/Full có thể tự cách ly
    theo chính sách Defender sẵn có; Custom luôn chạy kèm -DisableRemediation (chỉ báo cáo).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-DeepScan.ps1
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-DeepScan.ps1 -Days 60 -DefenderScan Custom -SecretRoots D:\Code
#>
[CmdletBinding()]
param(
  [string]$OutDir,
  [int]$Days = 30,
  [ValidateSet('None','Quick','Custom','Full')][string]$DefenderScan = 'Quick',
  [string[]]$CustomScanPaths,
  [string[]]$SecretRoots,
  [int]$SecretDepth = 4,
  [int]$FileHuntDepth = 6,
  [switch]$SkipSecrets,
  [switch]$SkipFileHunt,
  [switch]$SkipFirewallMap
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference   = 'SilentlyContinue'
$script:StartTime = Get-Date
$since = (Get-Date).AddDays(-$Days)
if (-not $OutDir) {
  $OutDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ('DeepScan-{0}-{1:yyyyMMdd-HHmmss}' -f $env:COMPUTERNAME, $script:StartTime)
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).ProviderPath
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'raw') | Out-Null

$script:Findings  = New-Object System.Collections.Generic.List[object]
$script:Unchecked = New-Object System.Collections.Generic.List[object]
$script:Raw       = [ordered]@{}
$script:ActionLog = Join-Path $OutDir 'actions.log'
$script:SigCache  = @{}
$script:ProcById  = @{}
$script:FwMap     = @{}
$script:Software  = @()
$script:IsAdmin   = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- danh sách mẫu
$script:TunnelRx = '(?i)^(ngrok|cloudflared|frpc|frps|chisel|ligolo(-ng)?|revsocks|gost|npc|nps|ncat|nc|nc64|socat|plink|pinggy|bore|localtonet|playit|rathole|iox|stowaway|venom|ssf)\.exe$'
$script:TunnelNameRx = '(?i)ngrok|cloudflared|frpc|frps|chisel|ligolo|revsocks|gost|ncat|socat|plink|pinggy|localtonet|playit|rathole|stowaway'
$script:RemoteRx = '(?i)anydesk|teamviewer|tv_w32|tv_x64|screenconnect|connectwise|meshagent|meshcentral|rustdesk|ultraviewer|deskin|splashtop|srservice|logmein|lmiguardian|gotoassist|rutserv|rfusclient|remoteutilities|ammyy|aa_v3|supremo|dwagent|dwservice|zohoassist|zaservice|parsec|remoting_host|tvnserver|tightvnc|winvnc|ultravnc|vncserver|realvnc|radmin|rserver3|client32|netsupport|atera|ateraagent|syncro|level\.exe|action1|todesk|sunlogin|oray|awesun|aweray|hoptodesk|getscreen|islonline|bomgar|beyondtrust|tailscale|zerotier'
$script:LolbinRx = '(?i)^(mshta|wscript|cscript|regsvr32|rundll32|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|cmstp|odbcconf|forfiles|hh|msxsl|wmic|scriptrunner|pcalua|mavinject|msiexec)\.exe$'
$script:LolArgRx = '(?i)(https?://|\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|javascript:|vbscript:|scrobj|-urlcache|/transfer|\.sct\b|\.hta\b|\\\\[0-9]{1,3}\.[0-9]{1,3}\.|/i:http)'
$script:PsBadRx  = '(?i)(\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest|\biwr\s|\biex[\s(]|invoke-expression|start-bitstransfer|-w(indowstyle)?\s+h(idden)?|bypass\s+-nop|-nop\s+.*-w\s+hidden|reflection\.assembly|virtualalloc|amsiutils)'
$script:WebParentRx = '(?i)^(w3wp|sqlservr|winword|excel|powerpnt|outlook|onenote|mspub|msaccess|visio|acrord32|acrobat|foxitpdfreader|foxitphantompdf|httpd|nginx|php-cgi|php|tomcat\d*|tomcat\d*w|jboss|wps|et|wpp|hwp|exchange|umworkerprocess|msexchange.*)\.exe$'
$script:ShellChildRx = '(?i)^(cmd|powershell|pwsh|whoami|net|net1|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|nltest|systeminfo|tasklist|quser|query|curl|wget|bash|sh|ipconfig|arp|route|netstat|klist|dsquery|adfind)\.exe$'
$script:HackToolRx = '(?i)mimikatz|mimi(drv|lib)|procdump|nanodump|lazagne|rubeus|sharphound|bloodhound|seatbelt|winpeas|psexe(c|svc)|paexec|remcom|csexec|impacket|wmiexec|smbexec|atexec|secretsdump|kerbrute|crackmapexec|netexec|nxc\.exe|responder|inveigh|rclone|megasync|megacmd|winscp\.com|filezilla|7za?\.exe|advanced_ip_scanner|advanced port scanner|netscan|angryip|nmap|masscan|anydesk|cobalt|beacon|sliver|havoc|brute ratel|badger|metasploit|meterpreter|powersploit|nishang|empire|covenant|chisel|ngrok|ligolo|gost|frpc|plink|kekeo|pypykatz|dumpert|handlekatz|pplkiller|pplblade|edrsandblast|killav|gmer|processhacker|systeminformer|pchunter|defendercontrol|dcontrol|wiper|vssadmin'
$script:RansomExtRx = '(?i)\.(locked|encrypted|crypted|crypt|enc|lockbit|lockbit3|akira|ryk|conti|babuk|blackcat|alphv|phobos|eking|djvu|stop|makop|mallox|8base|royal|blacksuit|play|medusa|rhysida|hive|cuba|lorenz|basta|clop|cl0p|nefilim|ragnar|avaddon|revil|sodinokibi|maze|egregor|darkside|wannacry|wncry|wcry|cerber|locky|zepto|odin|thor|aesir|zzzzz|crysis|dharma|arena|java|bip|combo|gamma|adobe|heets|wallet|onion|ransom)$'
$script:RansomNoteRx = '(?i)^(readme|read_me|read-me|how_to|how-to|howto|help_|_help|restore|recover|decrypt|unlock|ransom|!!!|_readme|info).*(decrypt|restore|recover|unlock|files|ransom|readme|instruction|help)[^\\]*\.(txt|html?|hta|rtf|url)$'
$script:AbusedDomainRx = '(?i)ngrok|trycloudflare|serveo|localtunnel|loca\.lt|pinggy|localtonet|playit\.gg|pastebin|paste\.ee|hastebin|ghostbin|transfer\.sh|temp\.sh|file\.io|anonfiles|gofile|catbox|0x0\.st|mega\.nz|mega\.co|duckdns|no-ip|noip|ddns|hopto|zapto|sytes|servebeer|portmap|\.onion|discord(app)?\.com/api/webhooks|api\.telegram\.org|ipinfo\.io|ip-api\.com|ifconfig\.me|icanhazip|checkip|myexternalip|webhook\.site|requestbin|pipedream|interactsh|oast\.|burpcollaborator|dnslog|ceye\.io|xss\.ht|rentry\.co|githubusercontent'
$script:WeakIds  = '(?i)(\\Everyone|^Everyone|BUILTIN\\Users|Authenticated Users|NT AUTHORITY\\INTERACTIVE|\\Domain Users)$'

# ---------------------------------------------------------------- tiện ích
function Write-ActionLog([string]$Text) {
  $line = '{0:yyyy-MM-dd HH:mm:ss}`t{1}' -f (Get-Date), $Text
  $line = $line -replace '`t', "`t"
  Add-Content -LiteralPath $script:ActionLog -Value $line -Encoding UTF8
  Write-Host $line
}
function Add-Finding {
  param([ValidateSet('Critical','High','Medium','Low','Info')][string]$Severity, [string]$Category, [string]$Title,
        [string]$Evidence, [string]$Recommendation, [switch]$Indicator, [string]$Confidence = 'Đã kiểm thấy')
  $script:Findings.Add([pscustomobject]@{ Severity=$Severity; Category=$Category; Title=$Title; Evidence=$Evidence;
    Recommendation=$Recommendation; Indicator=[bool]$Indicator; Confidence=$Confidence })
}
function Add-Unchecked([string]$Item, [string]$Reason) { $script:Unchecked.Add([pscustomobject]@{ Item=$Item; Reason=$Reason }) }
function Invoke-Section {
  param([string]$Name, [scriptblock]$Block)
  Write-ActionLog "BEGIN $Name"
  $t0 = Get-Date
  try { $r = & $Block; $script:Raw[$Name] = $r }
  catch { $script:Raw[$Name] = "ERROR: $($_.Exception.Message)"; Add-Unchecked $Name "Lỗi khi chạy: $($_.Exception.Message)" }
  try { ConvertTo-Json -InputObject @($script:Raw[$Name]) -Depth 5 | Out-File -LiteralPath (Join-Path $OutDir "raw\$Name.json") -Encoding utf8 } catch {}
  Write-ActionLog ("END   {0} ({1:n0}s)" -f $Name, ((Get-Date) - $t0).TotalSeconds)
}
function Get-RegVal([string]$Path, [string]$Name) { try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null } }
function Get-RegValues([string]$Path) {
  $o = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
  if (-not $o) { return @() }
  foreach ($p in $o.PSObject.Properties) { if ($p.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { [pscustomobject]@{ Name=$p.Name; Value="$($p.Value)" } } }
}
function Limit-Text([string]$s, [int]$Max = 400) { if (-not $s) { return $s }; if ($s.Length -gt $Max) { return $s.Substring(0, $Max) + '…' }; $s }
function Protect-Secret([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '(?i)\b(bearer|basic|negotiate|ntlm)\s+[A-Za-z0-9._~+/=-]{8,}', '$1 ***'
  $s = $s -replace '(?i)(ConvertTo-SecureString\s+(-String\s+)?)("[^"]*"|''[^'']*''|\S+)', '$1***'
  $s = $s -replace '(?i)(\bnet1?(\.exe)?\s+user\s+("[^"]+"|[^\s/]+)\s+)("[^"]*"|[^\s/]\S*)', '$1***'
  $s = $s -replace '(?i)(\b(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)(\.exe)?\b[^|&;]*?\s-p)([^\s-]\S*)', '$1***'
  $s = $s -replace '(?i)((password|passwd|pwd|pass|token|secret|apikey|api[_-]?key|access[_-]?key|client[_-]?secret|auth|authorization|sig|signature|key)\s*[=:]\s*)("[^"]*"|''[^'']*''|\S+)', '$1***'
  $s = $s -replace '(?i)(\s-{1,2}(p|pw|pwd|pass|password|token|key|secret|apikey|api-key|auth)[\s=]+)("[^"]*"|\S+)', '$1***'
  $s = $s -replace '://[^/\s:@]+:[^@\s/]+@', '://***:***@'
  $s = $s -replace '(?i)(\s-e(nc|ncodedcommand)?\s+)[A-Za-z0-9+/=]{20,}', '$1<base64 đã ẩn>'
  $s = $s -replace '(?i)(ghp|gho|github_pat|glpat|xox[baprs]|sk|pk|rk|AKIA|ASIA|AIza)[-_A-Za-z0-9]{12,}', '<token đã ẩn>'
  $s
}
function Resolve-SysPath([string]$p) {
  if (-not $p) { return $p }
  $p = [Environment]::ExpandEnvironmentVariables($p.Trim())
  $p = $p -replace '^\\\?\?\\', '' -replace '^\\\\\?\\', ''
  $p = $p -replace '(?i)^\\SystemRoot', $env:SystemRoot
  $p = $p -replace '(?i)^system32\\', "$env:SystemRoot\System32\"
  $p
}
function Get-ExePathFromCommand([string]$Cmd) {
  if (-not $Cmd) { return $null }
  $c = Resolve-SysPath $Cmd
  if ($c -match '^"([^"]+)"') { return $matches[1] }
  if ($c -match '(?i)^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|com|scr|cpl|ocx))(\s|,|$)') { return $matches[1] }
  ($c -split '\s')[0]
}
function Get-SigStatus([string]$Path) {
  if (-not $Path) { return 'NoPath' }
  $p = Resolve-SysPath $Path
  if ($script:SigCache.ContainsKey($p)) { return $script:SigCache[$p] }
  $s = 'Missing'
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    try {
      $a = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
      $s = "$($a.Status)"
      if ($a.Status -eq 'Valid' -and $a.SignerCertificate) { $s = 'Valid:' + ((($a.SignerCertificate.Subject -split ',')[0]) -replace '^CN=', '' -replace '"', '') }
    } catch { $s = 'Unreadable' }
  }
  $script:SigCache[$p] = $s
  $s
}
function Get-LeafName([string]$p) { if (-not $p) { return '' }; $q = $p.Trim().Trim('"'); $i = $q.LastIndexOfAny([char[]]@([char]92,[char]47)); if ($i -ge 0) { return $q.Substring($i + 1) }; $q }
function Get-Ancestry([int]$ProcessId, [int]$Max = 6) {
  $names = @(); $cur = $script:ProcById[$ProcessId]; $guard = 0
  while ($cur -and $guard -lt $Max) { $par = $script:ProcById[[int]$cur.ParentProcessId]; if (-not $par -or $par.ProcessId -eq $cur.ProcessId) { break }; $names += $par.Name; $cur = $par; $guard++ }
  $names
}
$script:AgentRx = '(?i)^(claude|codex|cursor|windsurf|antigravity|agy|opencode|qwen|gemini|copilot-runtime|code|code - insiders|idea64|pycharm64|goland64|webstorm64|rider64|datagrip64|devenv|windowsterminal|tabby|wezterm-gui|alacritty)\.exe$'
function Test-StdPath([string]$p) { $p -and ($p -match '(?i)^[A-Z]:\\(Windows|Program Files|Program Files \(x86\))\\') }
function Test-DropPath([string]$p) {
  if (-not $p) { return $false }
  ($p -match '(?i)\\(AppData\\Local\\Temp|Windows\\Temp|Users\\Public|\$Recycle\.Bin|PerfLogs|Downloads|INetCache|Content\.Outlook|Windows\\Tasks|Windows\\Debug|Windows\\Fonts|Windows\\Installer\\\{)\\') -or
  ($p -match '(?i)\\AppData\\(Roaming|Local|LocalLow)\\[^\\]+\.(exe|dll|scr|ps1|vbs|js|jse|bat|cmd|hta|com)$') -or
  ($p -match '(?i)^[A-Z]:\\ProgramData\\[^\\]+\.(exe|dll|scr|ps1|vbs|js|bat|cmd|hta)$') -or
  ($p -match '(?i)^[A-Z]:\\[^\\]+\.(exe|dll|scr|ps1|vbs|js|bat|cmd|hta)$' -and $p -notmatch '(?i)^[A-Z]:\\(UniKeyNT|unikey)\.exe$')
}
function Get-WeakWriteAce([string]$p) {
  if (-not $p -or -not (Test-Path -LiteralPath $p)) { return @() }
  try {
    @((Get-Acl -LiteralPath $p).Access | Where-Object {
      $_.AccessControlType -eq 'Allow' -and "$($_.IdentityReference)" -match $script:WeakIds -and
      "$($_.FileSystemRights)" -match 'Write|Modify|FullControl|CreateFiles|AppendData|ChangePermissions|TakeOwnership' -and
      "$($_.PropagationFlags)" -notmatch 'InheritOnly' } | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" } | Select-Object -Unique)
  } catch { @() }
}
function Test-PublicIP([string]$ip) {
  if (-not $ip) { return $false }
  $ip = $ip -replace '^::ffff:', ''
  if ($ip -match '^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.)') { return $false }
  if ($ip -match '(?i)^(::1?$|::$|fe80:|fc|fd|ff)') { return $false }
  $true
}
function ConvertTo-Ver([string]$s) {
  $m = [regex]::Match("$s", '\d+(\.\d+){0,3}')
  if (-not $m.Success) { return $null }
  $v = $m.Value; if ($v -notmatch '\.') { $v = "$v.0" }
  try { [version]$v } catch { $null }
}
function Get-EvtData($e) {
  $h = @{}
  try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } } } catch {}
  $h
}
function Get-Events([string]$Log, [int[]]$Id, [datetime]$Start, [int]$Max = 500) {
  try { @(Get-WinEvent -FilterHashtable @{ LogName=$Log; Id=$Id; StartTime=$Start } -MaxEvents $Max -ErrorAction Stop) }
  catch {
    if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound' -or $_.Exception.Message -match '(?i)no events') { @() }
    else { Add-Unchecked "Log $Log ($($Id -join ','))" $_.Exception.Message; @() }
  }
}
function Get-FilesPruned {
  param([string]$Root, [int]$Depth = 4, [string[]]$Include = @('*'),
        [string]$PruneRegex = '(?i)\\(node_modules|\.git|\.svn|\.hg|\.venv|venv|env|site-packages|__pycache__|\.gradle|\.m2|\.npm|\.nuget|\.cargo|\.rustup|go\\pkg|target|build|dist|out|\.next|\.nuxt|\.cache|bower_components|vendor|\.idea|\.vs|obj|bin\\Debug|bin\\Release|WinSxS|Installer|assembly|Microsoft\.NET|servicing|SoftwareDistribution|DriverStore)$')
  if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return }
  $stack = New-Object System.Collections.Stack
  $stack.Push(@($Root, 0))
  while ($stack.Count -gt 0) {
    $it = $stack.Pop(); $d = $it[0]; $lvl = $it[1]
    try {
      foreach ($f in [IO.Directory]::EnumerateFiles($d)) {
        $n = Get-LeafName $f
        foreach ($pat in $Include) { if ($n -like $pat) { $f; break } }
      }
    } catch {}
    if ($lvl -lt $Depth) {
      try {
        foreach ($sd in [IO.Directory]::EnumerateDirectories($d)) {
          if ($sd -match $PruneRegex) { continue }
          try { if (([IO.File]::GetAttributes($sd) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue } } catch { continue }
          $stack.Push(@($sd, ($lvl + 1)))
        }
      } catch {}
    }
  }
}
function Get-TcpConn([string]$State) {
  if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    return @(Get-NetTCPConnection -State $State -ErrorAction SilentlyContinue | ForEach-Object {
      [pscustomobject]@{ LocalAddress="$($_.LocalAddress)"; LocalPort=$_.LocalPort; RemoteAddress="$($_.RemoteAddress)"; RemotePort=$_.RemotePort; OwningProcess=$_.OwningProcess } })
  }
  $want = @{ Established='ESTABLISHED'; Listen='LISTENING' }[$State]
  @(netstat -ano -p TCP | ForEach-Object {
    if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)') {
      if ($matches[5] -eq $want) { [pscustomobject]@{ LocalAddress=$matches[1].Trim('[',']'); LocalPort=[int]$matches[2]; RemoteAddress=$matches[3].Trim('[',']'); RemotePort=[int]$matches[4]; OwningProcess=[int]$matches[6] } }
    } })
}
function Get-InboundAllowMap {
  # Lấy toàn bộ filter một lần rồi ghép theo InstanceID (nhanh hơn gọi từng rule nhiều lần).
  $map = @{}
  $rules = @{}; foreach ($r in @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue)) { $rules[$r.Name] = $r }
  if ($rules.Count -eq 0) { return $map }
  $addr = @{}; foreach ($a in @(Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)) { if ($rules.ContainsKey($a.InstanceID)) { $addr[$a.InstanceID] = ($a.RemoteAddress -join ',') } }
  foreach ($af in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
    if (-not $rules.ContainsKey($af.InstanceID)) { continue }
    $prog = "$($af.Program)"
    if (-not $prog -or $prog -eq 'Any' -or $prog -eq 'System') { continue }
    $r = $rules[$af.InstanceID]
    $k = ([Environment]::ExpandEnvironmentVariables($prog)).ToLower()
    $entry = "{0}|{1}|{2}" -f $r.Profile, $addr[$af.InstanceID], $r.DisplayName
    if ($map.ContainsKey($k)) { $map[$k] = @($map[$k]) + $entry } else { $map[$k] = @($entry) }
  }
  $map
}
function ConvertFrom-Rot13([string]$s) {
  -join ($s.ToCharArray() | ForEach-Object {
    $c = [int]$_
    if ($c -ge 65 -and $c -le 90) { [char](65 + ($c - 65 + 13) % 26) }
    elseif ($c -ge 97 -and $c -le 122) { [char](97 + ($c - 97 + 13) % 26) }
    else { $_ } })
}

Write-ActionLog ("START DeepScan host={0} user={1}\{2} admin={3} days={4} out={5}" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME, $script:IsAdmin, $Days, $OutDir)

# ================================================================ S01 Hệ thống
Invoke-Section 'S01_HeThong' {
  $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $o = [pscustomobject]@{
    Host=$env:COMPUTERNAME; User="$env:USERDOMAIN\$env:USERNAME"; Elevated=$script:IsAdmin
    OS=$os.Caption; DisplayVersion=$cv.DisplayVersion; Build="$($cv.CurrentBuild).$($cv.UBR)"
    Role=$(switch ($cs.DomainRole) { 0 {'Standalone workstation'} 1 {'Member workstation'} 2 {'Standalone server'} 3 {'Member server'} 4 {'Backup DC'} 5 {'Primary DC'} default {"$($cs.DomainRole)"} })
    Domain=$cs.Domain; PartOfDomain=$cs.PartOfDomain; Model="$($cs.Manufacturer) $($cs.Model)"
    LastBoot=$os.LastBootUpTime; InstallDate=$os.InstallDate; ScanStart=$script:StartTime
    TimeZone=(Get-TimeZone).Id; PSVersion="$($PSVersionTable.PSVersion)"; LookbackDays=$Days
  }
  $script:SysInfo = $o
  if ($cs.DomainRole -ge 2) { Add-Finding 'Info' 'Phạm vi' 'Máy này là máy chủ' "Vai trò: $($o.Role)" 'Máy đang phục vụ: tránh quét nặng giờ cao điểm, mỗi lần một máy trong cụm.' }
  $o
}

# ================================================================ S02 Phiên đăng nhập
Invoke-Section 'S02_PhienDangNhap' {
  $rows = @(query user 2>$null | Select-Object -Skip 1 | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  foreach ($r in $rows) {
    if ($r -match '(?i)rdp-tcp') { Add-Finding 'Medium' 'Tài khoản' 'Có phiên RDP đang mở' $r 'Xác nhận phiên này của ai. Có thể là đồng nghiệp: báo người duyệt, không tự đăng xuất.' }
  }
  $rows
}

# ================================================================ S03 Tiến trình
Invoke-Section 'S03_TienTrinh' {
  $procs = @(Get-CimInstance Win32_Process)
  foreach ($p in $procs) { $script:ProcById[[int]$p.ProcessId] = $p }
  $seenRemote = @{}
  $out = foreach ($p in $procs) {
    $path = "$($p.ExecutablePath)" -replace '^\\\\\?\\', ''
    $par = $script:ProcById[[int]$p.ParentProcessId]
    $sig = ''
    if ($path -and $path -notmatch '(?i)^[A-Z]:\\Windows\\') { $sig = Get-SigStatus $path }
    [pscustomobject]@{ Name=$p.Name; PID=$p.ProcessId; PPID=$p.ParentProcessId; Parent=$(if ($par) { $par.Name } else { '' })
      Path=$path; Signature=$sig; Created=$p.CreationDate; CommandLine=(Limit-Text (Protect-Secret "$($p.CommandLine)") 400) }
  }
  foreach ($o in $out) {
    $n = "$($o.Name)"; $cl = "$($o.CommandLine)"
    if ($o.Path -and (Test-DropPath $o.Path) -and $o.Signature -notlike 'Valid*') {
      Add-Finding 'High' 'Mã độc' "Tiến trình chưa ký chạy từ thư mục hay bị thả mã độc: $n" "PID $($o.PID), $($o.Path), chữ ký: $($o.Signature), cha: $($o.Parent)" 'Ghi SHA256 (Get-FileHash), không chạy/mở file. Đề xuất cách ly (5.4) khi người duyệt đồng ý.' -Indicator
    }
    if ($n -match '^(powershell|pwsh)\.exe$' -and $cl -match $script:PsBadRx) {
      $chain = @(Get-Ancestry ([int]$o.PID)); $chainTxt = ($chain -join ' < ')
      $signedAgent = $false; $cur = $script:ProcById[[int]$o.PID]; $hop = 0
      while ($cur -and $hop -lt 6 -and -not $signedAgent) {
        $par = $script:ProcById[[int]$cur.ParentProcessId]; if (-not $par -or $par.ProcessId -eq $cur.ProcessId) { break }
        if ($par.Name -match $script:AgentRx -and $par.ExecutablePath -and "$(Get-SigStatus $par.ExecutablePath)" -like 'Valid:*') { $signedAgent = $true }
        $cur = $par; $hop++
      }
      if ($signedAgent) {
        Add-Finding 'Low' 'Mã độc' 'PowerShell tham số Bypass/-enc do công cụ AI/IDE khởi chạy' "PID $($o.PID), chuỗi cha: $chainTxt" 'Thường là terminal của IDE hoặc AI agent (Claude Code, Codex, Cursor…). Xác nhận chuỗi cha đúng là công cụ đó.' -Confidence 'Lành tính nhiều khả năng'
      } else {
        Add-Finding 'High' 'Mã độc' 'PowerShell đang chạy với tham số tải/giải mã/ẩn cửa sổ' "PID $($o.PID), chuỗi cha: $chainTxt. Dòng lệnh đã che bí mật, xem raw\S03_TienTrinh.json" 'Ghi cây tiến trình. Không kết thúc tiến trình khi chưa có người duyệt.' -Indicator
      }
    }
    if ($n -match $script:LolbinRx -and $cl -match $script:LolArgRx) {
      Add-Finding 'High' 'Mã độc' "LOLBin $n chạy với tham số đáng ngờ" "PID $($o.PID), cha: $($o.Parent)" 'Điều tra file/URL được gọi. Không chạy lại, không tải URL.' -Indicator
    }
    if ($o.Parent -match $script:WebParentRx -and $n -match $script:ShellChildRx) {
      Add-Finding 'Critical' 'Mã độc' "Ứng dụng $($o.Parent) sinh tiến trình $n" "PID $($o.PID) (cha PID $($o.PPID))" 'Dấu hiệu webshell/macro độc. Báo người duyệt ngay, đề xuất cách ly mạng (5.2).' -Indicator
    }
    if ($n -match $script:TunnelRx -or ($o.Path -and (Get-LeafName $o.Path) -match $script:TunnelNameRx)) {
      Add-Finding 'High' 'Mã độc' "Công cụ tạo đường hầm đang chạy: $n" "PID $($o.PID), $($o.Path)" 'Hỏi ai chạy. Không ai nhận thì coi là kênh điều khiển của kẻ tấn công: khẩn.' -Indicator
    } elseif (($n -match $script:RemoteRx -or "$($o.Path)" -match $script:RemoteRx) -and -not $seenRemote.ContainsKey(([regex]::Match("$n $($o.Path)", $script:RemoteRx).Value).ToLower())) {
      $seenRemote[([regex]::Match("$n $($o.Path)", $script:RemoteRx).Value).ToLower()] = 1
      Add-Finding 'Medium' 'Truy cập từ xa' "Phần mềm điều khiển từ xa đang chạy: $n" "PID $($o.PID), $($o.Path)" 'Hỏi người dùng có tự cài không. Có: đặt mật khẩu mạnh, chỉ bật khi cần. Không: xử lý như cửa hậu.'
    }
    if ("$n $($o.Path)" -match $script:HackToolRx -and $n -notmatch '(?i)^(7z|7zg|7zfm|filezilla|winscp|anydesk|systeminformer|processhacker)\.exe$') {
      Add-Finding 'High' 'Mã độc' "Tiến trình trùng tên công cụ tấn công: $n" "PID $($o.PID), $($o.Path)" 'Xác nhận có phải công cụ của quản trị viên/pentest không.' -Indicator
    }
  }
  $out | Sort-Object Name
}

# ================================================================ S04 Mạng & cổng
Invoke-Section 'S04_MangKetNoi' {
  if (-not $SkipFirewallMap) { $script:FwMap = Get-InboundAllowMap } else { Add-Unchecked 'Bản đồ rule tường lửa theo chương trình' 'Bỏ qua do -SkipFirewallMap' }
  $est = foreach ($c in (Get-TcpConn 'Established')) {
    if (Test-PublicIP $c.RemoteAddress) {
      $p = $script:ProcById[[int]$c.OwningProcess]
      [pscustomobject]@{ Remote=$c.RemoteAddress; Port=$c.RemotePort; PID=$c.OwningProcess; Process=$(if ($p) { $p.Name }); Path=$(if ($p) { "$($p.ExecutablePath)" }) }
    }
  }
  $seenUnc = @{}
  foreach ($e in $est) {
    if ($e.Path -and (Test-DropPath $e.Path)) { Add-Finding 'Critical' 'Mã độc' "Tiến trình từ thư mục tạm kết nối ra Internet: $($e.Process)" "$($e.Remote):$($e.Port), PID $($e.PID), $($e.Path)" 'Báo người duyệt ngay, đề xuất cách ly mạng (5.2). Không tự kết nối tới IP này.' -Indicator }
    elseif ($e.Process -match '(?i)^(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|certutil|bitsadmin|msbuild|installutil|notepad|calc|werfault|dllhost|svchost_)\.exe$' -and $e.Process -notmatch '^svchost') {
      Add-Finding 'High' 'Mã độc' "Tiến trình hệ thống $($e.Process) kết nối ra Internet" "$($e.Remote):$($e.Port), PID $($e.PID)" 'Kiểm dòng lệnh và tiến trình cha. Tra IP trên threat intel, không kết nối tới IP.' -Indicator }
    elseif ($e.Port -notin 80,443,8443,53,853,993,995,587,465,143,110,25,22,123,3478,5222,5228,19302 -and -not $seenUnc.ContainsKey("$($e.Process)|$($e.Remote)|$($e.Port)")) {
      $seenUnc["$($e.Process)|$($e.Remote)|$($e.Port)"] = 1
      Add-Finding 'Low' 'Mạng' "Kết nối ra cổng không phổ biến: $($e.Process) → $($e.Remote):$($e.Port)" "PID $($e.PID), $($e.Path)" 'Xác nhận ứng dụng này cần cổng đó (VPN, game, đồng bộ…).' }
  }
  $sysOwners = '(?i)^(System|svchost|lsass|wininit|services|spoolsv|Idle)$'
  $lis = foreach ($l in (Get-TcpConn 'Listen')) {
    $p = $script:ProcById[[int]$l.OwningProcess]
    [pscustomobject]@{ Local="$($l.LocalAddress):$($l.LocalPort)"; Address=$l.LocalAddress; Port=$l.LocalPort; PID=$l.OwningProcess
      Process=$(if ($p) { $p.Name -replace '\.exe$','' }); Path=$(if ($p) { "$($p.ExecutablePath)" }) }
  }
  $seen = @{}
  foreach ($l in $lis) {
    if ($l.Address -match '^(127\.|::1$)') { continue }
    if ($l.Process -match $sysOwners) { continue }
    $key = "$($l.Process)|$($l.Port)"; if ($seen.ContainsKey($key)) { continue }; $seen[$key] = 1
    $rules = @(); if ($l.Path) { $rules = @($script:FwMap[$l.Path.ToLower()]) | Where-Object { $_ } }
    $pub = @($rules | Where-Object { $_ -match '^(Any|[^|]*Public)' })
    if ($pub.Count -gt 0) {
      Add-Finding 'Medium' 'Mạng' "$($l.Process) nghe cổng $($l.Port) trên mọi mạng và được tường lửa cho phép ở profile Public" "$($l.Local), $($l.Path); rule: $(($pub | Select-Object -First 2) -join ' ; ')" 'Kiểm cổng có yêu cầu xác thực không. Không cần truy cập từ máy khác: cho nghe 127.0.0.1 hoặc tắt rule Public.' -Confidence 'Đã kiểm thấy; chưa kiểm xác thực'
    } elseif ($rules.Count -gt 0) {
      Add-Finding 'Low' 'Mạng' "$($l.Process) nghe cổng $($l.Port) và có rule cho phép (Private/Domain)" "$($l.Local); rule: $(($rules | Select-Object -First 2) -join ' ; ')" 'Hợp lý nếu cần chia sẻ trong mạng tin cậy.'
    } else {
      Add-Finding 'Info' 'Mạng' "$($l.Process) nghe cổng $($l.Port) trên mọi địa chỉ (tường lửa chưa thấy rule cho phép)" "$($l.Local), $($l.Path)" 'Thường bị tường lửa chặn. Nên cấu hình nghe 127.0.0.1 nếu chỉ dùng nội bộ máy.'
    }
    if ($l.Path -and (Test-DropPath $l.Path)) { Add-Finding 'Critical' 'Mã độc' "Tiến trình từ thư mục tạm đang nghe cổng $($l.Port)" "$($l.Local), $($l.Path)" 'Nghi cửa hậu. Báo người duyệt ngay.' -Indicator }
  }
  $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in '0.0.0.0','::' } | ForEach-Object {
    $p = $script:ProcById[[int]$_.OwningProcess]; "{0}:{1} {2}" -f $_.LocalAddress, $_.LocalPort, $(if ($p) { $p.Name }) } | Sort-Object -Unique)
  [pscustomobject]@{ EstablishedPublic=@($est); ListenTcp=@($lis | Sort-Object Port); ListenUdpAny=$udp }
}

# ================================================================ S05 Service
Invoke-Section 'S05_Service' {
  $all = @(Get-CimInstance Win32_Service)
  $out = foreach ($s in $all) {
    $exe = Resolve-SysPath (Get-ExePathFromCommand $s.PathName)
    $sig = '(windows)'; if ($exe -and $exe -notmatch '(?i)^[A-Z]:\\Windows\\') { $sig = Get-SigStatus $exe }
    [pscustomobject]@{ Name=$s.Name; Display=$s.DisplayName; State=$s.State; Start=$s.StartMode; Account=$s.StartName; PathName=(Protect-Secret $s.PathName); Exe=$exe; Signature=$sig; Description=(Limit-Text $s.Description 160) }
  }
  foreach ($o in $out) {
    $nonStd = $o.Exe -and -not (Test-StdPath $o.Exe)
    $sysAcct = "$($o.Account)" -match '(?i)LocalSystem|^SYSTEM$|NT AUTHORITY\\(SYSTEM|LocalService|NetworkService)'
    if ($o.Exe -and -not (Test-Path -LiteralPath $o.Exe) -and $o.Start -eq 'Auto' -and $o.Exe -match '\\') {
      Add-Finding 'Low' 'Bám trụ' "Service mồ côi (file chạy không còn): $($o.Name)" "$($o.Exe), tài khoản $($o.Account)" 'Ai tạo lại được file ở đường dẫn này sẽ có mã chạy theo service. Nếu không dùng: sc.exe delete (cần duyệt).'
    } elseif ($nonStd -and $o.Signature -notlike 'Valid*' -and $sysAcct) {
      if (Test-DropPath $o.Exe) { Add-Finding 'High' 'Mã độc' "Service chạy quyền hệ thống từ thư mục tạm: $($o.Name)" "$($o.Exe), chữ ký $($o.Signature), $($o.State)/$($o.Start)" 'Nghi cửa hậu. Không xoá service (bằng chứng). Đề xuất disable + stop theo 5.3 khi được duyệt.' -Indicator }
      else { Add-Finding 'Medium' 'Bám trụ' "Service chưa ký ngoài thư mục chuẩn chạy quyền hệ thống: $($o.Name)" "$($o.Exe), chữ ký $($o.Signature), $($o.State)/$($o.Start), mô tả: $($o.Description)" 'Xác nhận service này là của phần mềm đã biết.' }
    }
    if ($o.PathName -and $o.PathName -notmatch '^\s*"' -and $o.PathName -notmatch '(?i)^[A-Z]:\\Windows\\' -and (($o.PathName -split '(?i)\.exe')[0] -match ' ')) {
      Add-Finding 'Medium' 'Leo quyền' "Đường dẫn service có dấu cách nhưng thiếu ngoặc kép: $($o.Name)" "$($o.PathName)" 'Bọc ImagePath trong ngoặc kép (cần duyệt, sửa registry).'
    }
    if ($nonStd -and $sysAcct -and (Test-Path -LiteralPath $o.Exe)) {
      $w = @(Get-WeakWriteAce $o.Exe) + @(Get-WeakWriteAce (Split-Path $o.Exe)) | Where-Object { $_ }
      if ($w.Count -gt 0) { Add-Finding 'High' 'Leo quyền' "User thường ghi được vào file/thư mục của service quyền hệ thống: $($o.Name)" "$($o.Exe) ← $(($w | Select-Object -Unique) -join '; ')" 'Bỏ quyền ghi của Users/Authenticated Users trên thư mục này (cần duyệt).' }
    }
  }
  [pscustomobject]@{ TotalServices=$all.Count; NonWindows=@($out | Where-Object { $_.Signature -ne '(windows)' }) }
}

# ================================================================ S06 Nhật ký sự kiện (không cần admin)
Invoke-Section 'S06_SuKien' {
  $r = [ordered]@{}
  $r.Svc7045 = @(Get-Events 'System' 7045 $since 200 | ForEach-Object {
    $d = Get-EvtData $_
    $o = [pscustomobject]@{ Time=$_.TimeCreated; Name=$d.ServiceName; Image=(Protect-Secret $d.ImagePath); Account=$d.AccountName; StartType=$d.StartType }
    if ("$($o.Image)" -match '(?i)(cmd(\.exe)?\s+/c|powershell|pwsh|mshta|rundll32|regsvr32|\\temp\\|\\users\\public\\|\\appdata\\|%comspec%|\\\\127\.0\.0\.1\\|admin\$|echo\s)' -or (Test-DropPath (Get-ExePathFromCommand $o.Image))) {
      Add-Finding 'Critical' 'Mã độc' "Service được cài với lệnh đáng ngờ: $($o.Name)" ("{0:yyyy-MM-dd HH:mm} | {1} | {2}" -f $o.Time, (Limit-Text $o.Image 200), $o.Account) 'Mẫu điển hình của PsExec/Cobalt Strike/kẻ tấn công lan ngang. Báo người duyệt ngay.' -Indicator
    }
    $o })
  $r.LogCleared104 = @(Get-Events 'System' 104 $since 50 | ForEach-Object { [pscustomobject]@{ Time=$_.TimeCreated; Msg=(Limit-Text $_.Message 160) } })
  if ($r.LogCleared104.Count -gt 0) { Add-Finding 'High' 'Mã độc' 'Có log sự kiện bị xoá (System 104)' (($r.LogCleared104 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1}' -f $_.Time, $_.Msg }) -join ' || ') 'Xác nhận ai xoá log. Kẻ tấn công hay xoá log để giấu dấu vết.' -Indicator }
  $defLog = 'Microsoft-Windows-Windows Defender/Operational'
  $r.DefenderDetections = @(Get-Events $defLog @(1006,1007,1008,1015,1116,1117,1118,1119) $since 300 | ForEach-Object {
    $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Id=$_.Id; Threat=$d.'Threat Name'; Severity=$d.'Severity Name'; Path=$d.Path; Action=$d.'Action Name'; Process=$d.'Process Name'; User=$d.'Detection User' } })
  $r.DefenderConfig = @(Get-Events $defLog @(5001,5004,5007,5008,5010,5012,5013) $since 300 | ForEach-Object {
    $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Id=$_.Id; Old=(Limit-Text $d.'Old Value' 200); New=(Limit-Text $d.'New Value' 200) } })
  $excl = @($r.DefenderConfig | Where-Object { $_.Id -eq 5007 -and "$($_.New) $($_.Old)" -match '(?i)\\Exclusions\\' })
  if ($excl.Count -gt 0) { Add-Finding 'High' 'Mã độc' "Danh sách loại trừ của Defender bị thay đổi $($excl.Count) lần" (($excl | Select-Object -First 6 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1}' -f $_.Time, (Limit-Text "$($_.New)" 150) }) -join ' || ') 'Xác nhận từng loại trừ là do người dùng/công cụ dev thêm. Loại trừ lạ = dấu hiệu kẻ tấn công giấu mã độc.' -Indicator }
  $off = @($r.DefenderConfig | Where-Object { $_.Id -in 5001,5010,5012 })
  if ($off.Count -gt 0) { Add-Finding 'High' 'Mã độc' "Defender từng bị tắt bảo vệ ($($off.Count) sự kiện 5001/5010/5012)" (($off | Select-Object -First 5 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} id {1}' -f $_.Time, $_.Id }) -join '; ') 'Xác nhận ai tắt. Tắt Defender là bước quen thuộc trước khi thả mã độc.' -Indicator }
  $det = @($r.DefenderDetections | Where-Object { $_.Id -in 1006,1116 })
  if ($det.Count -gt 0) {
    $names = ($det | Group-Object Threat | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
    $paths = ($det | Select-Object -ExpandProperty Path -Unique | Select-Object -First 5) -join ' || '
    Add-Finding 'High' 'Mã độc' "Defender phát hiện $($det.Count) lần trong $Days ngày" "Mối đe doạ: $names. Đường dẫn: $paths" 'Đối chiếu từng đường dẫn: file của chính người dùng (PoC, công cụ pentest) hay file lạ. Không mở file. Kiểm 1117 xem đã xử lý chưa.' -Indicator -Confidence 'Đã kiểm thấy; cần phân loại'
  }
  $fail = @($r.DefenderDetections | Where-Object { $_.Id -in 1008,1118,1119 })
  if ($fail.Count -gt 0) { Add-Finding 'Critical' 'Mã độc' "Defender xử lý mối đe doạ THẤT BẠI $($fail.Count) lần" (($fail | Select-Object -First 5 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1} {2}' -f $_.Time, $_.Threat, $_.Path }) -join ' || ') 'Mã độc có thể vẫn còn. Báo người duyệt ngay.' -Indicator }
  $psLog = 'Microsoft-Windows-PowerShell/Operational'
  try {
    $ps = @(Get-WinEvent -FilterHashtable @{ LogName=$psLog; Id=4104; Level=3; StartTime=$since } -MaxEvents 500 -ErrorAction Stop | Where-Object { $_.TimeCreated -lt $script:StartTime })
    $r.PsSuspiciousBlocks = @($ps | ForEach-Object { $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Path=$d.Path; ScriptBlockId=$d.ScriptBlockId } })
    if ($ps.Count -gt 0) {
      $paths = ($r.PsSuspiciousBlocks | Group-Object Path | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { "$(if ($_.Name) { $_.Name } else { '(lệnh gõ tay/ẩn danh)' }) x$($_.Count)" }) -join '; '
      Add-Finding 'Medium' 'Mã độc' "PowerShell tự gắn cờ $($ps.Count) đoạn script đáng ngờ (4104 mức Warning)" "Nguồn: $paths" 'Xem script nguồn (không chép nội dung vào báo cáo). Script của công cụ dev/quản trị thường cũng bị gắn cờ.' -Confidence 'Cần phân loại'
    }
  } catch { if ($_.Exception.Message -notmatch '(?i)no events') { Add-Unchecked 'PowerShell Operational 4104' $_.Exception.Message } else { $r.PsSuspiciousBlocks = @() } }
  try {
    $r.TaskRegistered106 = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106; StartTime=$since } -MaxEvents 200 -ErrorAction Stop | ForEach-Object { $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Task=$d.TaskName; User=$d.UserContext } })
  } catch { $r.TaskRegistered106 = 'không đọc được (log thường tắt hoặc thiếu quyền)' }
  [pscustomobject]$r
}

# ================================================================ S07 Tác vụ hẹn giờ
Invoke-Section 'S07_TacVuHenGio' {
  $out = foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    $isMs = $t.TaskPath -like '\Microsoft\*'
    foreach ($a in @($t.Actions)) {
      $exe = Resolve-SysPath "$($a.Execute)"; $targs = Protect-Secret "$($a.Arguments)"
      if (-not $exe -and $a.ClassId) { $exe = "COM:$($a.ClassId)" }
      $exe = "$exe".Trim().Trim('"')
      if ($exe -and $exe -notmatch '^COM:' -and $exe -notmatch '[\\/]' -and $exe -notmatch '^%') { $exe = Join-Path $env:windir "System32\$exe" }
      $flag = ''
      $exeName = Get-LeafName "$exe"
      if ((Test-DropPath $exe) -or ("$targs" -match '(?i)\\(appdata\\local\\temp|users\\public|windows\\temp)\\')) { $flag = 'drop' }
      elseif ($exeName -match '(?i)^(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl|forfiles|conhost)\.exe$' -and "$targs" -match "$($script:PsBadRx)|$($script:LolArgRx)") { $flag = 'lolbin' }
      elseif ($isMs -and $exe -and $exe -notmatch '^COM:' -and -not (Test-StdPath $exe) -and $exe -notmatch '(?i)^%|\\ProgramData\\Microsoft\\Windows Defender\\Platform\\|\\Program Files( \(x86\))?\\(Windows |Microsoft|Common Files\\microsoft)') { $flag = 'ms-path-nonstd' }
      if (-not $isMs -or $flag) {
        $sig = ''; if ($exe -and $exe -notmatch '^COM:' -and -not ($exe -match '(?i)^[A-Z]:\\Windows\\')) { $sig = Get-SigStatus $exe }
        if ($flag -eq 'ms-path-nonstd' -and "$sig" -match '^Valid:.*Microsoft') { $flag = '' }
        if ($flag -eq 'ms-path-nonstd' -and "$sig" -eq 'Missing') { $flag = 'ms-missing' }
        if (-not $isMs -or $flag) {
        $info = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        $o = [pscustomobject]@{ Task="$($t.TaskPath)$($t.TaskName)"; State="$($t.State)"; RunAs=$t.Principal.UserId; RunLevel="$($t.Principal.RunLevel)"; Hidden=$t.Settings.Hidden
          Exe=$exe; Args=(Limit-Text $targs 300); Signature=$sig; Author=$t.Author; Date=$t.Date; LastRun=$info.LastRunTime; Flag=$flag }
        if ($flag -eq 'drop') { Add-Finding 'High' 'Bám trụ' "Tác vụ hẹn giờ chạy file từ thư mục tạm: $($o.Task)" "$exe $(Limit-Text $targs 150) | RunAs $($o.RunAs)" 'Nghi bám trụ. Không xoá tác vụ (bằng chứng). Disable khi được duyệt.' -Indicator }
        elseif ($flag -eq 'lolbin') { Add-Finding 'High' 'Bám trụ' "Tác vụ hẹn giờ gọi $exeName với tham số đáng ngờ: $($o.Task)" "RunAs $($o.RunAs); tham số đã che bí mật, xem raw" 'Nghi bám trụ. Xác nhận nguồn gốc tác vụ.' -Indicator }
        elseif ($flag -eq 'ms-path-nonstd') { Add-Finding 'High' 'Bám trụ' "Tác vụ đội lốt Microsoft nhưng chạy file ngoài thư mục chuẩn: $($o.Task)" "$exe, chữ ký $sig" 'Kẻ tấn công hay giấu tác vụ trong \Microsoft\Windows\. Xác nhận nguồn gốc.' -Indicator }
        elseif ($flag -eq 'ms-missing') { Add-Finding 'Info' 'Bám trụ' "Tác vụ hệ thống trỏ tới file không có: $($o.Task)" "$exe" 'Thường là tính năng tuỳ chọn chưa cài. Không cần xử lý.' }
        elseif ($sig -and $sig -notlike 'Valid*' -and $exe -notmatch '^COM:') { Add-Finding 'Low' 'Bám trụ' "Tác vụ hẹn giờ chạy file chưa ký: $($o.Task)" "$exe ($sig)" 'Xác nhận là của phần mềm đã biết.' }
        $o
        }
      }
    }
  }
  @($out)
}

# ================================================================ S08 Autorun & bám trụ nâng cao
Invoke-Section 'S08_BamTru' {
  $r = [ordered]@{}
  $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce'
  $r.Run = @(foreach ($k in $runKeys) { foreach ($v in (Get-RegValues $k)) {
    $exe = Resolve-SysPath (Get-ExePathFromCommand $v.Value); $sig = Get-SigStatus $exe
    $o = [pscustomobject]@{ Key=$k; Name=$v.Name; Command=(Protect-Secret $v.Value); Exe=$exe; Signature=$sig }
    if ((Test-DropPath $exe) -or $v.Value -match $script:PsBadRx -or ($exe -match '(?i)\\(mshta|wscript|cscript|rundll32|regsvr32)\.exe$' -and $v.Value -match $script:LolArgRx)) {
      Add-Finding 'High' 'Bám trụ' "Mục khởi động đáng ngờ: $($v.Name)" "$k | $(Limit-Text $o.Command 200) | $sig" 'Nghi bám trụ. Ghi hash file, không chạy. Gỡ khi được duyệt (sao lưu key trước).' -Indicator }
    elseif ($sig -notlike 'Valid*') { Add-Finding 'Low' 'Bám trụ' "Mục khởi động trỏ tới file chưa ký/không còn: $($v.Name)" "$k | $exe ($sig)" 'Xác nhận là phần mềm đã biết; mục trỏ tới file không còn thì dọn được.' }
    $o } })
  $startDirs = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
  $sh = $null; try { $sh = New-Object -ComObject WScript.Shell } catch {}
  $r.StartupFolder = @(foreach ($d in $startDirs) { Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
    $target = ''; if ($_.Extension -eq '.lnk' -and $sh) { try { $lk = $sh.CreateShortcut($_.FullName); $target = "$($lk.TargetPath) $(Protect-Secret $lk.Arguments)" } catch {} }
    $o = [pscustomobject]@{ File=$_.FullName; Modified=$_.LastWriteTime; Target=(Limit-Text $target 300) }
    if ($_.Extension -match '(?i)^\.(vbs|vbe|js|jse|bat|cmd|ps1|hta|exe|scr|wsf|url)$' -or $target -match $script:PsBadRx -or (Test-DropPath (Get-ExePathFromCommand $target))) {
      Add-Finding 'High' 'Bám trụ' "File khởi động đáng ngờ trong thư mục Startup: $($_.Name)" "$($_.FullName) → $(Limit-Text $target 150)" 'Ghi hash, không mở. Cách ly khi được duyệt.' -Indicator }
    $o } })
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $r.Winlogon = [pscustomobject]@{ Shell=(Get-RegVal $wl 'Shell'); Userinit=(Get-RegVal $wl 'Userinit'); TaskMan=(Get-RegVal $wl 'Taskman'); AppSetup=(Get-RegVal $wl 'AppSetup')
    HKCU_Shell=(Get-RegVal 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'); HKCU_Load=(Get-RegVal 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' 'Load'); HKCU_Run=(Get-RegVal 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' 'Run') }
  if ($r.Winlogon.Shell -and $r.Winlogon.Shell -notmatch '(?i)^explorer\.exe$') { Add-Finding 'Critical' 'Bám trụ' 'Winlogon Shell bị thay đổi' "Shell = $($r.Winlogon.Shell)" 'Bám trụ kinh điển. Báo người duyệt ngay.' -Indicator }
  if ($r.Winlogon.Userinit -and $r.Winlogon.Userinit -notmatch '(?i)^\s*C:\\Windows\\system32\\userinit\.exe,?\s*$') { Add-Finding 'Critical' 'Bám trụ' 'Winlogon Userinit bị thay đổi' "Userinit = $($r.Winlogon.Userinit)" 'Bám trụ kinh điển. Báo người duyệt ngay.' -Indicator }
  foreach ($x in 'HKCU_Shell','HKCU_Load','HKCU_Run','TaskMan','AppSetup') { if ($r.Winlogon.$x) { Add-Finding 'High' 'Bám trụ' "Khoá khởi động hiếm dùng có giá trị: $x" "$x = $($r.Winlogon.$x)" 'Hiếm khi phần mềm hợp lệ dùng. Xác nhận nguồn gốc.' -Indicator } }
  $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
  $r.IFEO = @(Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
    $dbg = Get-RegVal $_.PSPath 'Debugger'; $gf = Get-RegVal $_.PSPath 'GlobalFlag'
    if ($dbg) { Add-Finding 'High' 'Bám trụ' "IFEO Debugger gắn vào $($_.PSChildName)" "Debugger = $dbg" 'Kỹ thuật chiếm quyền chạy (sethc/utilman backdoor). Xác nhận là công cụ debug của dev.' -Indicator; [pscustomobject]@{ Image=$_.PSChildName; Debugger=$dbg; GlobalFlag=$gf } }
    elseif ($gf -and ([int]$gf -band 0x200)) { [pscustomobject]@{ Image=$_.PSChildName; Debugger=''; GlobalFlag=$gf } } })
  $r.SilentProcessExit = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
    $m = Get-RegVal $_.PSPath 'MonitorProcess'; if ($m) { Add-Finding 'High' 'Bám trụ' "SilentProcessExit theo dõi $($_.PSChildName)" "MonitorProcess = $m" 'Kỹ thuật bám trụ ít gặp. Xác nhận nguồn gốc.' -Indicator }
    [pscustomobject]@{ Image=$_.PSChildName; Monitor=$m } })
  foreach ($w in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $ai = Get-RegVal $w 'AppInit_DLLs'; $load = Get-RegVal $w 'LoadAppInit_DLLs'
    if ($ai -and "$ai".Trim()) { Add-Finding $(if ($load -eq 1) { 'High' } else { 'Low' }) 'Bám trụ' 'AppInit_DLLs có giá trị' "$w | AppInit_DLLs=$ai | LoadAppInit_DLLs=$load" 'DLL này được nạp vào mọi tiến trình có user32. Xác nhận nguồn gốc.' -Indicator:($load -eq 1) }
  }
  $r.AppCertDlls = @(Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls')
  if ($r.AppCertDlls.Count -gt 0) { Add-Finding 'High' 'Bám trụ' 'AppCertDlls có giá trị' (($r.AppCertDlls | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ') 'Hiếm khi hợp lệ. Xác nhận nguồn gốc.' -Indicator }
  $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $r.LSA = [pscustomobject]@{ Auth=@(Get-RegVal $lsa 'Authentication Packages'); Sec=@(Get-RegVal $lsa 'Security Packages'); Notify=@(Get-RegVal $lsa 'Notification Packages'); OSConfigSec=@(Get-RegVal "$lsa\OSConfig" 'Security Packages') }
  $okPkg = '(?i)^(msv1_0|scecli|rassfm|kerberos|schannel|wdigest|tspkg|pku2u|cloudap|negoexts|livessp|msoidssp|pwdssp|""|)$'
  foreach ($p in @($r.LSA.Auth + $r.LSA.Sec + $r.LSA.Notify + $r.LSA.OSConfigSec)) { if ($p -and "$p" -notmatch $okPkg) { Add-Finding 'High' 'Bám trụ' "Gói LSA không mặc định: $p" 'Authentication/Security/Notification Packages' 'Gói LSA lạ có thể đánh cắp mật khẩu khi đăng nhập. Xác nhận là của phần mềm bảo mật/SSO đã biết.' -Indicator } }
  $r.NetshHelpers = @(Get-RegValues 'HKLM:\SOFTWARE\Microsoft\NetSh')
  foreach ($h in $r.NetshHelpers) { if ($h.Value -match '\\' -or $h.Value -notmatch '(?i)^(ifmon|rasmontr|authfwcfg|dhcpcmonitor|dot3cfg|fwcfg|hnetmon|netiohlp|netprofm|nettrace|nshhttp|nshipsec|nshwfp|rpcnsh|WcnNetsh|whhelper|wlancfg|wshelper|wwancfg|peerdistsh|dhcpmonitor|wfapigp|p2pnetsh|nshdnsclient|napmontr|rasmontr)\.dll$') { Add-Finding 'High' 'Bám trụ' "Netsh helper DLL lạ: $($h.Name)" "$($h.Value)" 'Netsh helper được nạp mỗi khi chạy netsh. Xác nhận nguồn gốc.' -Indicator } }
  $r.PrintMonitors = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name=$_.PSChildName; Driver=(Get-RegVal $_.PSPath 'Driver') } })
  foreach ($m in $r.PrintMonitors) { if ($m.Driver -and $m.Driver -notmatch '(?i)^(localspl|tcpmon|usbmon|APMon|AppMon|VirtualMon|WSDMon|FXSMON|PJLMON|MSONPMON|winprint|inetpp|lprmon|SnagitMon|MonMgr|Monitor)\w*\.dll$') { Add-Finding 'Medium' 'Bám trụ' "Print monitor không mặc định: $($m.Name)" "$($m.Driver)" 'DLL print monitor chạy trong spoolsv (SYSTEM). Xác nhận là driver máy in đã cài.' } }
  $r.BootExecute = @(Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute')
  if (($r.BootExecute -join ' ') -notmatch '^(autocheck autochk \*\s*)+$') { Add-Finding 'High' 'Bám trụ' 'BootExecute khác mặc định' ($r.BootExecute -join ' | ') 'Chạy trước khi Windows khởi động xong. Xác nhận (một số phần mềm chống virus/chống phân mảnh dùng).' -Indicator }
  $r.ServiceDll = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $d = Get-RegVal "$($_.PSPath)\Parameters" 'ServiceDll'; if (-not $d) { $d = Get-RegVal $_.PSPath 'ServiceDll' }
    if ($d) { $dp = Resolve-SysPath $d; if ($dp -notmatch '(?i)\\(system32|syswow64)\\') { $sig = Get-SigStatus $dp
      if ($sig -notlike 'Valid:Microsoft*') { Add-Finding 'High' 'Bám trụ' "svchost ServiceDll ngoài System32: $($_.PSChildName)" "$dp ($sig)" 'Nghi chiếm service hệ thống. Xác nhận nguồn gốc.' -Indicator }
      [pscustomobject]@{ Service=$_.PSChildName; Dll=$dp; Signature=$sig } } } })
  $r.ActiveSetup = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue | ForEach-Object {
    $s = Get-RegVal $_.PSPath 'StubPath'; if ($s) { $exe = Resolve-SysPath (Get-ExePathFromCommand $s)
      if (($exe -match '\\' -and -not (Test-StdPath $exe) -and $exe -notmatch '(?i)^%') -or $s -match $script:PsBadRx -or (Test-DropPath $exe)) { Add-Finding 'Medium' 'Bám trụ' "Active Setup StubPath ngoài thư mục chuẩn: $($_.PSChildName)" (Limit-Text (Protect-Secret $s) 200) 'Chạy mỗi khi user đăng nhập lần đầu. Xác nhận nguồn gốc.' }
      [pscustomobject]@{ Id=$_.PSChildName; StubPath=(Protect-Secret $s) } } })
  $r.WmiConsumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ Class=$_.CimClass.CimClassName; Name=$_.Name; Command=(Limit-Text (Protect-Secret "$($_.CommandLineTemplate)$($_.ScriptText)") 200) } })
  $r.WmiBindings = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Filter="$($_.Filter)"; Consumer="$($_.Consumer)" } })
  foreach ($c in $r.WmiConsumers) { if ($c.Name -notmatch '^(SCM Event Log Consumer|BVTConsumer)$') { Add-Finding 'Critical' 'Bám trụ' "WMI event consumer lạ: $($c.Name)" "$($c.Class) | $($c.Command)" 'Bám trụ không file qua WMI. Báo người duyệt ngay. Không xoá (bằng chứng).' -Indicator } }
  $hkcuClsid = 'HKCU:\Software\Classes\CLSID'
  $r.ComHKCU = @(Get-ChildItem $hkcuClsid -ErrorAction SilentlyContinue | ForEach-Object {
    $id = $_.PSChildName
    foreach ($sub in 'InprocServer32','LocalServer32','TreatAs','ScriptletURL') {
      $v = Get-RegVal "$($_.PSPath)\$sub" '(default)'
      if ($v) {
        $exe = Resolve-SysPath (Get-ExePathFromCommand $v); $sig = if ($sub -in 'InprocServer32','LocalServer32') { Get-SigStatus $exe } else { '' }
        $shadow = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$id"
        $o = [pscustomobject]@{ CLSID=$id; Type=$sub; Value=(Limit-Text $v 250); Signature=$sig; ShadowsHKLM=$shadow }
        if ($sub -eq 'ScriptletURL' -or (Test-DropPath $exe) -or ($v -match $script:PsBadRx)) { Add-Finding 'High' 'Bám trụ' "COM hijack đáng ngờ trong HKCU: $id" "$sub = $(Limit-Text $v 200) ($sig)" 'Nghi chiếm COM để bám trụ. Xác nhận nguồn gốc.' -Indicator }
        elseif ($shadow -and $sig -notlike 'Valid*' -and $sig -ne 'Missing') { Add-Finding 'Medium' 'Bám trụ' "HKCU ghi đè CLSID hệ thống bằng file chưa ký: $id" "$sub = $(Limit-Text $v 200) ($sig)" 'Có thể là phần mềm văn phòng (WPS…) chiếm CLSID của Office. Xác nhận.' }
        $o
      }
    } })
  $profiles = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost,
    "$env:USERPROFILE\Documents\PowerShell\Microsoft.PowerShell_profile.ps1", "$env:USERPROFILE\Documents\PowerShell\profile.ps1",
    "$env:USERPROFILE\Documents\WindowsPowerShell\profile.ps1", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\profile.ps1") | Select-Object -Unique
  $r.PsProfiles = @(foreach ($p in $profiles) { if ($p -and (Test-Path -LiteralPath $p)) { $c = Get-Content -LiteralPath $p -Raw; $bad = [bool]($c -match $script:PsBadRx)
    if ($bad) { Add-Finding 'High' 'Bám trụ' 'PowerShell profile chứa lệnh tải/giải mã' "$p ($($c.Length) byte)" 'Profile chạy mỗi lần mở PowerShell. Đọc nội dung (không chép vào báo cáo) để xác nhận.' -Indicator }
    [pscustomobject]@{ Path=$p; Bytes=$c.Length; Modified=(Get-Item -LiteralPath $p).LastWriteTime; Suspicious=$bad } } })
  $offDirs = "$env:APPDATA\Microsoft\Word\STARTUP", "$env:APPDATA\Microsoft\Excel\XLSTART", "$env:APPDATA\Microsoft\AddIns", "$env:APPDATA\Microsoft\Templates", "$env:ProgramFiles\Microsoft Office\root\Office16\STARTUP", "$env:ProgramFiles\Microsoft Office\root\Office16\XLSTART"
  $r.OfficeStartup = @(foreach ($d in $offDirs) { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '(?i)^Normal(Email)?\.dotm$|^~' } | ForEach-Object {
    if ($_.Extension -match '(?i)^\.(dotm|xlam|xla|xlsm|xltm|wll|xll|ppam|dll|exe)$') { Add-Finding 'Medium' 'Bám trụ' "Add-in Office tự nạp: $($_.Name)" "$($_.FullName), sửa $($_.LastWriteTime)" 'Macro/add-in tự nạp mỗi lần mở Office. Xác nhận nguồn gốc.' }
    [pscustomobject]@{ File=$_.FullName; Modified=$_.LastWriteTime } } })
  $r.Bits = @(try { Get-BitsTransfer -AllUsers:$script:IsAdmin -ErrorAction Stop | ForEach-Object {
    $o = [pscustomobject]@{ Name=$_.DisplayName; State="$($_.JobState)"; Owner=$_.OwnerAccount; Files=(($_.FileList | ForEach-Object { "$($_.RemoteName) -> $($_.LocalName)" }) -join ' ; ') }
    if ($o.Files -match '(?i)\.(exe|dll|ps1|vbs|js|hta|bat|scr)\b') { Add-Finding 'High' 'Bám trụ' "BITS job tải file thực thi: $($o.Name)" (Limit-Text $o.Files 250) 'BITS hay bị lạm dụng để tải và bám trụ. Không tải URL đó.' -Indicator }
    $o } } catch { @() })
  [pscustomobject]$r
}

# ================================================================ S09 Tài khoản
Invoke-Section 'S09_TaiKhoan' {
  $users = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name=$_.Name; Enabled=$_.Enabled; LastLogon=$_.LastLogon; PasswordLastSet=$_.PasswordLastSet; PasswordRequired=$_.PasswordRequired; Description=$_.Description; SID="$($_.SID)" } })
  $admins = @(try { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name) ($($_.ObjectClass), $($_.PrincipalSource))" } } catch { (net localgroup administrators) | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'completed successfully|thành công' } })
  $rdpUsers = @(try { Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction Stop | ForEach-Object { "$($_.Name)" } } catch { @() })
  foreach ($u in $users) {
    if ($u.Name -eq 'Guest' -or $u.SID -match '-501$') { if ($u.Enabled) { Add-Finding 'High' 'Tài khoản' 'Tài khoản Guest đang bật' $u.Name 'Tắt Guest (cần duyệt).' } ; continue }
    if ($u.Enabled -and -not $u.PasswordRequired) { Add-Finding 'Low' 'Tài khoản' "Tài khoản có cờ PasswordRequired=False: $($u.Name)" "PasswordRequired=False" 'Cờ này thường False với tài khoản tạo lúc cài Windows dù đã đặt mật khẩu. Xác nhận tài khoản có mật khẩu/Windows Hello; nếu không, đặt mật khẩu (cần duyệt).' -Confidence 'Cần xác nhận' }
    if ($u.Enabled -and $u.PasswordLastSet -and $u.PasswordLastSet -gt $since -and $u.Name -ne $env:USERNAME) { Add-Finding 'Medium' 'Tài khoản' "Tài khoản đổi/tạo mật khẩu trong $Days ngày: $($u.Name)" "PasswordLastSet $($u.PasswordLastSet)" 'Xác nhận tài khoản và lần đổi mật khẩu này.' -Confidence 'Cần xác nhận' }
  }
  if ($rdpUsers.Count -gt 0) { Add-Finding 'Info' 'Tài khoản' 'Nhóm Remote Desktop Users có thành viên' ($rdpUsers -join ', ') 'Xác nhận ai cần RDP.' }
  $na = (net accounts) -join "`n"
  $minLen = [regex]::Match($na, '(?im)^Minimum password length.*?(\d+)').Groups[1].Value
  $lock = [regex]::Match($na, '(?im)^Lockout threshold.*?:\s*(\S+)').Groups[1].Value
  if ($minLen -ne '' -and [int]$minLen -lt 8) { Add-Finding 'Medium' 'Tài khoản' "Chính sách mật khẩu cục bộ: độ dài tối thiểu $minLen" 'net accounts' 'Đặt tối thiểu 12: net accounts /minpwlen:12 (cần duyệt). Hoàn tác: /minpwlen:<giá trị cũ>.' }
  if ($lock -match '^(0|Never)$') { Add-Finding 'Medium' 'Tài khoản' 'Không khoá tài khoản khi nhập sai mật khẩu' "Lockout threshold: $lock" 'Đặt ngưỡng khoá 10 lần (net accounts /lockoutthreshold:10, cần duyệt).' }
  [pscustomobject]@{ Users=$users; Administrators=$admins; RemoteDesktopUsers=$rdpUsers; NetAccounts=$na }
}

# ================================================================ S10 Defender & AV
Invoke-Section 'S10_Defender' {
  $st = $null; try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { Add-Unchecked 'Get-MpComputerStatus' $_.Exception.Message }
  $pf = $null; try { $pf = Get-MpPreference -ErrorAction Stop } catch {}
  $av = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name=$_.displayName; State=('0x{0:X}' -f $_.productState); Exe=$_.pathToSignedProductExe } })
  if ($st) {
    if (-not $st.RealTimeProtectionEnabled -and $st.AMRunningMode -ne 'Passive Mode') { Add-Finding 'High' 'Cấu hình' 'Defender: bảo vệ thời gian thực đang TẮT' "AMRunningMode=$($st.AMRunningMode)" 'Bật lại và tìm nguyên nhân bị tắt.' -Indicator }
    if ($st.AMRunningMode -eq 'Passive Mode') { Add-Finding 'Info' 'Cấu hình' 'Defender ở chế độ Passive (có AV khác)' (($av | ForEach-Object Name) -join ', ') 'Kiểm AV chính vẫn cập nhật và hoạt động.' }
    if (-not $st.IsTamperProtected) { Add-Finding 'Medium' 'Cấu hình' 'Defender: Tamper Protection tắt' 'IsTamperProtected=False' 'Bật Tamper Protection trong Windows Security.' }
    if ($st.AntivirusSignatureAge -gt 3) { Add-Finding 'Medium' 'Cấu hình' "Mẫu nhận diện Defender cũ $($st.AntivirusSignatureAge) ngày" "Cập nhật lần cuối $($st.AntivirusSignatureLastUpdated)" 'Kiểm Windows Update / kết nối mạng.' }
    if (-not $st.BehaviorMonitorEnabled -or -not $st.IoavProtectionEnabled -or -not $st.OnAccessProtectionEnabled) { Add-Finding 'High' 'Cấu hình' 'Defender: một số lớp bảo vệ đang tắt' "Behavior=$($st.BehaviorMonitorEnabled) IOAV=$($st.IoavProtectionEnabled) OnAccess=$($st.OnAccessProtectionEnabled)" 'Bật lại.' -Indicator }
  }
  $excl = $null
  if ($pf) {
    $exPaths = @($pf.ExclusionPath); $exProc = @($pf.ExclusionProcess); $exExt = @($pf.ExclusionExtension)
    $readable = -not ("$exPaths" -match 'Must be an administrator|N/A')
    if ($readable) {
      $excl = [pscustomobject]@{ Path=$exPaths; Process=$exProc; Extension=$exExt; IpAddress=@($pf.ExclusionIpAddress) }
      $all = @($exPaths + $exProc + $exExt) | Where-Object { $_ }
      if ($all.Count -gt 0) {
        $bad = @($all | Where-Object { $_ -match '(?i)^[A-Z]:\\?$|\\(temp|appdata|users\\public|programdata|downloads|windows)\\?$|^\*|^\.?(exe|dll|ps1|bat|vbs|js|tmp)$|powershell|cmd\.exe|rundll32|regsvr32' })
        Add-Finding $(if ($bad.Count) { 'High' } else { 'Medium' }) 'Cấu hình' "Defender có $($all.Count) mục loại trừ" ($all -join '; ') 'Xác nhận từng mục. Loại trừ cả ổ, Temp, AppData, đuôi .exe hay powershell là rất nguy hiểm.' -Indicator:($bad.Count -gt 0)
      }
    } else { Add-Unchecked 'Danh sách loại trừ của Defender' 'Cần quyền admin' }
  }
  $threats = @(try { Get-MpThreatDetection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Time=$_.InitialDetectionTime; ThreatID=$_.ThreatID; Success=$_.ActionSuccess; Resources=(($_.Resources) -join '; ') } } } catch { @() })
  $names = @(try { Get-MpThreat -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ ThreatID=$_.ThreatID; Name=$_.ThreatName; Severity=$_.SeverityID; Active=$_.IsActive; DidThreatExecute=$_.DidThreatExecute } } } catch { @() })
  foreach ($t in $names) { if ($t.Active -or $t.DidThreatExecute) { Add-Finding 'Critical' 'Mã độc' "Defender ghi nhận mối đe doạ $(if ($t.Active) { 'VẪN HOẠT ĐỘNG' } else { 'ĐÃ TỪNG CHẠY' }): $($t.Name)" "ThreatID $($t.ThreatID), Severity $($t.Severity)" 'Báo người duyệt ngay. Mã độc đã chạy thì máy cần dựng lại nếu có quyền SYSTEM.' -Indicator } }
  [pscustomobject]@{
    Status=$(if ($st) { $st | Select-Object AMRunningMode,AMProductVersion,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,OnAccessProtectionEnabled,AntispywareEnabled,AntivirusSignatureLastUpdated,AntivirusSignatureAge,QuickScanEndTime,QuickScanAge,FullScanEndTime,FullScanAge,IsVirtualMachine })
    Preferences=$(if ($pf) { $pf | Select-Object PUAProtection,MAPSReporting,SubmitSamplesConsent,CloudBlockLevel,CloudExtendedTimeout,EnableControlledFolderAccess,EnableNetworkProtection,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,DisableScriptScanning,@{n='AsrRuleCount';e={@($_.AttackSurfaceReductionRules_Ids).Count}} })
    Exclusions=$excl; ThreatHistory=$threats; ThreatCatalog=$names; OtherAV=$av }
}

# ================================================================ S11 Cấu hình bảo mật
Invoke-Section 'S11_CauHinhBaoMat' {
  $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $l = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $c = [ordered]@{}
  $c.EnableLUA = Get-RegVal $k 'EnableLUA'; $c.ConsentPromptBehaviorAdmin = Get-RegVal $k 'ConsentPromptBehaviorAdmin'; $c.PromptOnSecureDesktop = Get-RegVal $k 'PromptOnSecureDesktop'
  $c.LocalAccountTokenFilterPolicy = Get-RegVal $k 'LocalAccountTokenFilterPolicy'; $c.FilterAdministratorToken = Get-RegVal $k 'FilterAdministratorToken'
  $c.RunAsPPL = Get-RegVal $l 'RunAsPPL'; $c.LmCompatibilityLevel = Get-RegVal $l 'LmCompatibilityLevel'; $c.NoLMHash = Get-RegVal $l 'NoLMHash'; $c.DisableRestrictedAdmin = Get-RegVal $l 'DisableRestrictedAdmin'
  $c.WDigest = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
  $c.CachedLogonsCount = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
  try { $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop; $c.VBSStatus = $dg.VirtualizationBasedSecurityStatus; $c.SecurityServicesRunning = ($dg.SecurityServicesRunning -join ',') } catch { $c.VBSStatus = 'n/a' }
  $c.VulnDriverBlocklist = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
  $c.SmartAppControl = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
  $c.SmartScreen = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
  $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $c.RdpDeny = Get-RegVal $ts 'fDenyTSConnections'; $c.RdpNLA = Get-RegVal "$ts\WinStations\RDP-Tcp" 'UserAuthentication'; $c.RdpPort = Get-RegVal "$ts\WinStations\RDP-Tcp" 'PortNumber'
  try { $smb = Get-SmbServerConfiguration -ErrorAction Stop; $c.SMB1Server = $smb.EnableSMB1Protocol; $c.SMBSigningRequired = $smb.RequireSecuritySignature; $c.SMBEncrypt = $smb.EncryptData } catch { $c.SMB1Server = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' }
  $c.SMB1ClientStart = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
  $c.Shares = @(Get-CimInstance Win32_Share -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Path)" })
  foreach ($s in @('WinRM','RemoteRegistry','sshd','TermService','SNMP','TlntSvr','ftpsvc','W3SVC','MSSQLSERVER','Spooler')) { $sv = Get-Service $s -ErrorAction SilentlyContinue; if ($sv) { $c["Svc_$s"] = "$($sv.Status)/$($sv.StartType)" } }
  $c.AlwaysInstallElevated_HKLM = Get-RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
  $c.AlwaysInstallElevated_HKCU = Get-RegVal 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $c.AutoAdminLogon = Get-RegVal $wl 'AutoAdminLogon'; $c.DefaultPasswordPresent = [bool](Get-RegVal $wl 'DefaultPassword')
  $c.PSv2 = Test-Path "$env:SystemRoot\assembly\GAC_MSIL\System.Management.Automation\1.0.0.0__31bf3856ad364e35"
  $c.ScriptBlockLogging = Get-RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
  $c.ModuleLogging = Get-RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging'
  $c.ProcessCreationCmdline = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
  $c.LLMNR = Get-RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
  $c.NetBIOS = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Description)=$($_.TcpipNetbiosOptions)" })
  $c.WPAD = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start'
  $c.AutoRunPolicy = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
  $c.Sysmon = [bool](Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue)
  try { $sh = New-Object -ComObject Shell.Application; foreach ($d in (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Free -ne $null -and $_.Root -match '^[A-Z]:\\$' })) { $c["BitLocker_$($d.Name)"] = $sh.NameSpace($d.Root).Self.ExtendedProperty('System.Volume.BitLockerProtection') } } catch {}
  $c.FirewallProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name): Enabled=$($_.Enabled) In=$($_.DefaultInboundAction) Out=$($_.DefaultOutboundAction) Log=$($_.LogBlocked)" })
  $c.NetworkProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" })
  $pubRules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Where-Object { "$($_.Profile)" -match 'Public|Any' -and -not $_.DisplayGroup })
  $c.PublicInboundAllowNonBuiltin = $pubRules.Count
  $pubIds = @{}; foreach ($pr in $pubRules) { $pubIds[$pr.Name] = $pr }
  $appOf = @{}; foreach ($af in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) { if ($pubIds.ContainsKey($af.InstanceID)) { $appOf[$af.InstanceID] = $af.Program } }
  $portOf = @{}; foreach ($pf2 in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) { if ($pubIds.ContainsKey($pf2.InstanceID)) { $portOf[$pf2.InstanceID] = "$($pf2.Protocol)/$($pf2.LocalPort)" } }
  $c.PublicInboundAllowList = @($pubRules | Select-Object -First 120 | ForEach-Object { "{0} | {1} | {2}" -f $_.DisplayName, $portOf[$_.Name], $appOf[$_.Name] })

  if ($c.EnableLUA -eq 0) { Add-Finding 'High' 'Cấu hình' 'UAC bị tắt hoàn toàn' 'EnableLUA=0' 'Bật lại UAC (cần duyệt, cần khởi động lại).' }
  elseif ($c.ConsentPromptBehaviorAdmin -eq 0) { Add-Finding 'High' 'Cấu hình' 'UAC tự nâng quyền admin mà không hỏi' "ConsentPromptBehaviorAdmin=0, PromptOnSecureDesktop=$($c.PromptOnSecureDesktop)" 'Đặt ConsentPromptBehaviorAdmin=5, PromptOnSecureDesktop=1 (cần duyệt). Hoàn tác: 0/0.' }
  if ($c.LocalAccountTokenFilterPolicy -eq 1) { Add-Finding 'Medium' 'Cấu hình' 'LocalAccountTokenFilterPolicy=1 (admin cục bộ có full quyền qua mạng)' 'Thuận tiện cho pass-the-hash lan ngang' 'Xoá giá trị hoặc đặt 0 nếu không cần quản trị từ xa bằng tài khoản cục bộ.' }
  if ($c.WDigest -eq 1) { Add-Finding 'High' 'Cấu hình' 'WDigest lưu mật khẩu dạng rõ trong bộ nhớ' 'UseLogonCredential=1' 'Đặt 0. Kẻ tấn công hay bật khoá này trước khi dump LSASS.' -Indicator }
  if ($c.RunAsPPL -notin 1,2) { Add-Finding 'Medium' 'Cấu hình' 'LSA Protection (RunAsPPL) chưa bật' "RunAsPPL=$($c.RunAsPPL)" 'Bật RunAsPPL để chống dump mật khẩu từ LSASS.' }
  if ($c.LmCompatibilityLevel -ne $null -and $c.LmCompatibilityLevel -lt 3) { Add-Finding 'Medium' 'Cấu hình' "LmCompatibilityLevel=$($c.LmCompatibilityLevel) cho phép LM/NTLMv1" 'LSA' 'Đặt 5 (chỉ NTLMv2).' }
  if ($c.SMB1Server -eq $true -or $c.SMB1Server -eq 1) { Add-Finding 'High' 'Cấu hình' 'SMBv1 server đang bật' 'EnableSMB1Protocol=True' 'Tắt SMB1 (Disable-WindowsOptionalFeature SMB1Protocol, cần duyệt).' }
  if ($c.SMB1ClientStart -ne $null -and $c.SMB1ClientStart -ne 4) { Add-Finding 'Medium' 'Cấu hình' 'Driver SMBv1 client còn bật' "mrxsmb10 Start=$($c.SMB1ClientStart)" 'Gỡ tính năng SMB1 client.' }
  $nonDef = @($c.Shares | Where-Object { $_ -notmatch '^(ADMIN\$|IPC\$|[A-Z]\$|print\$)=' })
  if ($nonDef.Count) { Add-Finding 'Medium' 'Mạng' "Có $($nonDef.Count) thư mục chia sẻ không mặc định" ($nonDef -join '; ') 'Kiểm quyền share (Get-SmbShareAccess) và nhu cầu chia sẻ.' }
  if ($c.RdpDeny -eq 0) { Add-Finding $(if ($c.RdpNLA -eq 1) { 'Low' } else { 'High' }) 'Mạng' "RDP đang bật$(if ($c.RdpNLA -ne 1) { ' và KHÔNG có NLA' })" "Port $($c.RdpPort), NLA=$($c.RdpNLA)" 'Chỉ mở RDP qua VPN/dải quản trị, bật NLA, khoá tài khoản khi sai mật khẩu.' }
  if ($c.AlwaysInstallElevated_HKLM -eq 1 -and $c.AlwaysInstallElevated_HKCU -eq 1) { Add-Finding 'High' 'Leo quyền' 'AlwaysInstallElevated bật ở cả HKLM và HKCU' 'Mọi user cài MSI với quyền SYSTEM' 'Tắt cả hai giá trị (cần duyệt).' }
  if ($c.AutoAdminLogon -eq '1' -or $c.DefaultPasswordPresent) { Add-Finding 'High' 'Bí mật' 'Tự đăng nhập Windows, mật khẩu lưu trong registry' "AutoAdminLogon=$($c.AutoAdminLogon), DefaultPassword có=$($c.DefaultPasswordPresent)" 'Tắt AutoAdminLogon và xoá DefaultPassword, rồi đổi mật khẩu tài khoản đó.' }
  if ($c.PSv2) { Add-Finding 'Medium' 'Cấu hình' 'PowerShell v2 còn cài (vượt được AMSI và logging)' 'GAC System.Management.Automation 1.0' 'Gỡ tính năng MicrosoftWindowsPowerShellV2.' }
  if ($c.ScriptBlockLogging -ne 1) { Add-Finding 'Low' 'Cấu hình' 'Chưa bật ghi log PowerShell ScriptBlock' 'Policy EnableScriptBlockLogging chưa đặt' 'Bật để có bằng chứng khi điều tra.' }
  if ($c.LLMNR -ne 0) { Add-Finding 'Medium' 'Mạng' 'LLMNR đang bật' 'Policy EnableMulticast chưa đặt 0' 'Tắt LLMNR qua GPO "Turn off multicast name resolution" để chống giả mạo tên (Responder).' }
  if (@($c.NetBIOS | Where-Object { $_ -notmatch '=2$' }).Count) { Add-Finding 'Medium' 'Mạng' 'NetBIOS over TCP/IP đang bật trên một số card mạng' ($c.NetBIOS -join '; ') 'Tắt NetBIOS trên card không cần (2 = tắt).' }
  if ($c.VulnDriverBlocklist -eq 0) { Add-Finding 'Medium' 'Cấu hình' 'Danh sách chặn driver có lỗ hổng bị tắt' 'VulnerableDriverBlocklistEnable=0' 'Bật lại (kẻ tấn công dùng driver lỗi để tắt EDR).' -Indicator }
  if ("$($c.SecurityServicesRunning)" -notmatch '2') { Add-Finding 'Low' 'Cấu hình' 'Memory Integrity (HVCI) chưa chạy' "VBS=$($c.VBSStatus), services=$($c.SecurityServicesRunning)" 'Bật Core isolation → Memory integrity nếu phần cứng hỗ trợ.' }
  foreach ($bk in @($c.Keys | Where-Object { $_ -like 'BitLocker_*' })) { if ($c[$bk] -eq 2) { Add-Finding 'High' 'Cấu hình' "BitLocker tắt trên ổ $($bk -replace 'BitLocker_','')" "System.Volume.BitLockerProtection=2" 'Bật BitLocker, lưu khoá khôi phục ra ngoài máy.' } }
  foreach ($fp in $c.FirewallProfiles) { if ($fp -match 'Enabled=False') { Add-Finding 'High' 'Cấu hình' "Tường lửa tắt: $($fp.Split(':')[0])" $fp 'Bật lại tường lửa. Nếu không phải do người dùng tắt: dấu hiệu đáng ngờ.' } }
  if ($c.PublicInboundAllowNonBuiltin -gt 20) { Add-Finding 'Medium' 'Mạng' "$($c.PublicInboundAllowNonBuiltin) rule tường lửa cho phép kết nối vào ở profile Public" (($c.PublicInboundAllowList | Select-Object -First 12) -join ' || ') 'Dọn rule của app không cần nhận kết nối từ ngoài, xoá rule của phiên bản cũ (wf.msc).' }
  if ("$($c.Svc_Spooler)" -match 'Running' -and "$($script:SysInfo.Role)" -match 'DC') { Add-Finding 'High' 'Cấu hình' 'Print Spooler chạy trên Domain Controller' $c.Svc_Spooler 'Tắt Spooler trên DC (PrintNightmare).' }
  [pscustomobject]$c
}

# ================================================================ S12 Bản vá
Invoke-Section 'S12_BanVa' {
  $hf = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
  $lastSec = $hf | Where-Object { $_.Description -match 'Security' } | Select-Object -First 1
  $last = $hf | Select-Object -First 1
  $wu = @()
  try { $ses = New-Object -ComObject Microsoft.Update.Session; $se = $ses.CreateUpdateSearcher(); $n = $se.GetTotalHistoryCount()
    if ($n -gt 0) { $wu = @($se.QueryHistory(0, [Math]::Min(40, $n)) | ForEach-Object { [pscustomobject]@{ Date=$_.Date; Result=$_.ResultCode; Title=$_.Title } }) } } catch {}
  $lastCU = $wu | Where-Object { $_.Title -match '(?i)Cumulative Update for Windows|Security Update' -and $_.Result -eq 2 } | Select-Object -First 1
  $refDate = $null; if ($lastCU) { $refDate = $lastCU.Date } elseif ($lastSec) { $refDate = $lastSec.InstalledOn } elseif ($last) { $refDate = $last.InstalledOn }
  if ($refDate) { $age = [int]((Get-Date) - $refDate).TotalDays; if ($age -gt 45) { Add-Finding 'High' 'Bản vá' "Bản cập nhật tích luỹ/bảo mật Windows gần nhất cách đây $age ngày" "Ngày $refDate" 'Chạy Windows Update. Microsoft phát hành bản vá bảo mật mỗi tháng.' } elseif ($age -gt 35) { Add-Finding 'Medium' 'Bản vá' "Bản cập nhật Windows gần nhất cách đây $age ngày" "Ngày $refDate" 'Kiểm Windows Update có bản tháng này chưa.' } }
  else { Add-Unchecked 'Ngày cài bản vá Windows' 'Không đọc được Get-HotFix và lịch sử Windows Update' }
  $failed = @($wu | Where-Object { $_.Result -in 4,5 })
  if ($failed.Count -ge 3) { Add-Finding 'Medium' 'Bản vá' "$($failed.Count) bản cập nhật cài thất bại gần đây" (($failed | Select-Object -First 4 | ForEach-Object { "$($_.Date): $($_.Title)" }) -join ' || ') 'Kiểm lỗi Windows Update.' }
  $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
  if ($pending) { Add-Finding 'Low' 'Bản vá' 'Máy đang chờ khởi động lại để hoàn tất cập nhật' 'RebootRequired/RebootPending' 'Khởi động lại khi tiện (máy chủ: theo lịch, cần duyệt).' }
  [pscustomobject]@{ HotFix=@($hf | Select-Object -First 15 | ForEach-Object { "$($_.HotFixID) | $($_.Description) | $($_.InstalledOn)" }); WUHistory=$wu; RebootPending=$pending }
}

# ================================================================ S13 Phần mềm
Invoke-Section 'S13_PhanMem' {
  $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  $apps = @(Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and $_.DisplayName -notmatch '^(KB\d+|Security Update|Update for)' } |
    ForEach-Object { [pscustomobject]@{ Name="$($_.DisplayName)".Trim(); Version="$($_.DisplayVersion)"; Publisher="$($_.Publisher)"; InstallDate="$($_.InstallDate)"; Location="$($_.InstallLocation)" } } | Sort-Object Name, Version -Unique)
  $exeVer = @{}
  foreach ($e in @(
    @('Chrome', "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"), @('Chrome', "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"), @('Chrome(user)', "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"),
    @('Edge', "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"), @('Firefox', "$env:ProgramFiles\Mozilla Firefox\firefox.exe"), @('Brave', "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe"),
    @('WinRAR', "$env:ProgramFiles\WinRAR\WinRAR.exe"), @('WinRAR(x86)', "${env:ProgramFiles(x86)}\WinRAR\WinRAR.exe"), @('7-Zip', "$env:ProgramFiles\7-Zip\7z.exe"), @('7-Zip(x86)', "${env:ProgramFiles(x86)}\7-Zip\7z.exe"),
    @('PuTTY', "$env:ProgramFiles\PuTTY\putty.exe"), @('Notepad++', "$env:ProgramFiles\Notepad++\notepad++.exe"), @('AcrobatReader', "$env:ProgramFiles\Adobe\Acrobat DC\Acrobat\Acrobat.exe"))) {
    if (Test-Path -LiteralPath $e[1]) { $exeVer[$e[0]] = (Get-Item -LiteralPath $e[1]).VersionInfo.ProductVersion }
  }
  # Quy tắc ngưỡng: chỉ những lỗi đã biết chắc, cần đối chiếu bản mới nhất trên mạng ở bước sau.
  $rules = @(
    @{ Rx='^WinRAR';        Min='7.13';   Sev='High';   Why='CVE-2023-38831 (<6.23) và CVE-2025-8088 (<7.13) đã bị khai thác thật; WinRAR không tự cập nhật' },
    @{ Rx='^7-Zip';         Min='25.01';  Sev='High';   Why='CVE-2025-0411 (vượt Mark-of-the-Web, <24.09) và CVE-2025-55188 (<25.01)' },
    @{ Rx='^PuTTY';         Min='0.81';   Sev='High';   Why='CVE-2024-31497: khoá ECDSA P-521 có thể bị khôi phục (<0.81)' },
    @{ Rx='^WinSCP';        Min='6.3.3';  Sev='Medium'; Why='Nhúng PuTTY cũ (CVE-2024-31497)' },
    @{ Rx='^FileZilla';     Min='3.67.0'; Sev='Medium'; Why='Nhúng PuTTY cũ (CVE-2024-31497)' },
    @{ Rx='^Notepad\+\+';   Min='8.8.9';  Sev='Medium'; Why='Cơ chế cập nhật WinGUp bị chiếm (12/2025), sửa từ 8.8.9' },
    @{ Rx='^Python 3\.(\d+)'; Min='3.10'; Sev='Medium'; Why='Python <3.10 đã hết hỗ trợ bảo mật' },
    @{ Rx='^OpenVPN 2\.';   Min='2.6.14'; Sev='Medium'; Why='Nhiều CVE trên Windows (tapctl, interactive service); nhánh 2.6 đã sang Old Stable' },
    @{ Rx='^VMware Workstation'; Min='17.6.4'; Sev='Medium'; Why='VMSA-2025-0013 (thoát máy ảo) vá ở 17.6.4; có thông báo mới hơn' },
    @{ Rx='^Docker Desktop'; Min='4.59.0'; Sev='High';  Why='CVE-2026-6406 vượt ECI (<4.59) và nhiều CVE 2026 khác' },
    @{ Rx='^(Microsoft )?Visual C\+\+ 20(05|08)'; Min='999'; Sev='Low'; Why='Runtime rất cũ, không còn bản vá' },
    @{ Rx='^Java( \d+)? Update|^Java 8'; Min='999'; Sev='Medium'; Why='Oracle Java plugin/JRE 8 cũ, kiểm bản cập nhật' }
  )
  foreach ($a in $apps) {
    foreach ($rl in $rules) {
      if ($a.Name -match $rl.Rx) {
        $v = ConvertTo-Ver $a.Version; if ($a.Name -match '^Python 3\.(\d+)') { $v = [version]"3.$($matches[1])" }
        if ($rl.Min -eq '999' -or ($v -and $v -lt [version]$rl.Min)) { Add-Finding $rl.Sev 'Phần mềm' "$($a.Name) $($a.Version) đã lỗi thời" "$($rl.Why). Ngưỡng tối thiểu: $($rl.Min)" 'Cập nhật bản mới nhất từ trang chính thức (đối chiếu online trước khi khuyến nghị số phiên bản).' }
      }
    }
  }
  if ($exeVer['WinRAR'] -or $exeVer['WinRAR(x86)']) { $wv = ConvertTo-Ver ("$($exeVer['WinRAR'])$($exeVer['WinRAR(x86)'])"); if ($wv -and $wv -lt [version]'7.13' -and -not ($apps | Where-Object { $_.Name -match '^WinRAR' })) { Add-Finding 'High' 'Phần mềm' "WinRAR $wv (theo file exe) đã lỗi thời" 'CVE-2025-8088, CVE-2023-38831' 'Cập nhật WinRAR.' } }
  $attackSurface = '(?i)chrome|firefox|edge|brave|opera|vivaldi|winrar|7-zip|bandizip|peazip|adobe|acrobat|reader|foxit|pdf|zoom|teams|skype|telegram|discord|slack|whatsapp|zalo|openvpn|wireguard|forticlient|globalprotect|anyconnect|anydesk|teamviewer|ultraviewer|deskin|rustdesk|vmware|virtualbox|docker|java|jdk|jre|node\.js|python|git|putty|winscp|filezilla|mobaxterm|notepad\+\+|office|wps|libreoffice|vlc|tailscale|zerotier|warp|postgres|mysql|mariadb|sql server|mongodb|redis|xampp|laragon|wamp|php|nginx|apache|tomcat|iis|sharex|lightshot|qbittorrent|utorrent|bittorrent'
  $script:Software = @($apps | Where-Object { $_.Name -match $attackSurface })
  [pscustomobject]@{ Count=$apps.Count; AttackSurface=$script:Software; ExeVersions=$exeVer; All=$apps }
}

# ================================================================ S14 Runtime & PATH
Invoke-Section 'S14_RuntimePath' {
  $rt = [ordered]@{}
  foreach ($c in 'node','python','python3','py','java','git','php','ruby','go','dotnet','pwsh','perl','psql','mysql','docker','kubectl') {
    $g = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($g) { $rt[$c] = "$($g.Source) | $($g.Version)" }
  }
  $nodeV = $null; try { $nodeV = (& node --version 2>$null) } catch {}
  if ($nodeV -match '^v(\d+)\.') { $maj = [int]$matches[1]; $rt.nodeVersion = $nodeV
    if ($maj -lt 22 -or ($maj % 2 -eq 1 -and $maj -lt 27)) { Add-Finding 'Medium' 'Phần mềm' "Node.js $nodeV trong PATH đã hết hỗ trợ hoặc không phải LTS" "$($rt.node)" 'Chuyển sang Node LTS đang hỗ trợ (đối chiếu nodejs.org/en/about/previous-releases).' } }
  $javaV = $null; try { $javaV = (& java -version 2>&1 | Select-Object -First 1) -join '' } catch {}
  if ($javaV -match 'version "(1\.)?(\d+)') { $jm = [int]$matches[2]; $rt.javaVersion = $javaV
    if ($jm -lt 8 -or ($jm -notin 8,11,17,21,25 -and $jm -lt 26)) { Add-Finding 'Medium' 'Phần mềm' "Java $jm trong PATH không phải bản LTS đang hỗ trợ" $javaV 'Dùng JDK LTS (17, 21, 25).' } }
  $machinePath = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ })
  $sys32Idx = [Array]::FindIndex([string[]]$machinePath, [Predicate[string]]{ param($x) $x -match '(?i)\\Windows\\system32\\?$' })
  $wr = @()
  for ($i = 0; $i -lt $machinePath.Count; $i++) {
    $d = [Environment]::ExpandEnvironmentVariables($machinePath[$i])
    if (Test-Path -LiteralPath $d) { $ace = @(Get-WeakWriteAce $d); if ($ace.Count) { $wr += [pscustomobject]@{ Index=$i; Dir=$d; Ace=($ace -join '; ') } } }
    elseif ($d -and $d -notmatch '%') { $wr += [pscustomobject]@{ Index=$i; Dir=$d; Ace='(thư mục không tồn tại – ai tạo được thư mục này sẽ chèn được file vào PATH)' } }
  }
  $before = @($wr | Where-Object { $sys32Idx -ge 0 -and $_.Index -lt $sys32Idx })
  if ($before.Count) { Add-Finding 'High' 'Leo quyền' 'Thư mục user ghi được đứng TRƯỚC System32 trong PATH hệ thống' (($before | ForEach-Object { "$($_.Dir) ← $($_.Ace)" }) -join ' || ') 'Bỏ quyền ghi hoặc chuyển thư mục ra sau System32.' }
  if ($wr.Count) { Add-Finding 'Medium' 'Leo quyền' "$($wr.Count) thư mục trong PATH hệ thống cho user thường ghi hoặc không tồn tại" (($wr | Select-Object -First 8 | ForEach-Object { $_.Dir }) -join '; ') 'Bỏ quyền ghi của Authenticated Users/Users trên các thư mục này (thường do quyền mặc định của ổ D:). Xoá mục PATH không tồn tại.' }
  [pscustomobject]@{ Runtimes=$rt; MachinePath=$machinePath; WeakPathDirs=$wr }
}

# ================================================================ S15 Săn file
Invoke-Section 'S15_File' {
  if ($SkipFileHunt) { Add-Unchecked 'Săn file thực thi/ransomware' 'Bỏ qua do -SkipFileHunt'; return 'skipped' }
  $r = [ordered]@{}
  $exeInc = @('*.exe','*.dll','*.scr','*.com','*.cpl','*.ps1','*.psm1','*.vbs','*.vbe','*.js','*.jse','*.wsf','*.hta','*.bat','*.cmd','*.lnk','*.msi','*.jar','*.sys')
  $dropRoots = @("$env:LOCALAPPDATA\Temp", "$env:SystemRoot\Temp", "$env:PUBLIC", "$env:ProgramData", "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:APPDATA", "$env:LOCALAPPDATA", "$env:USERPROFILE\AppData\LocalLow", 'C:\PerfLogs', "$env:SystemRoot\Tasks", "$env:SystemRoot\Debug")
  $skipRx = '(?i)\\(Microsoft\\Windows Defender|Package Cache|chocolatey\\lib|Microsoft\\EdgeUpdate|Google\\GoogleUpdater|Google\\Chrome\\User Data|Microsoft\\Edge\\User Data|Mozilla\\Firefox\\Profiles|Packages\\|Microsoft\\WindowsApps|NVIDIA|Docker|JetBrains|Programs\\Microsoft VS Code|\.vscode\\extensions|npm-cache|pip\\cache|uv\\cache|pnpm|yarn|Claude-Data|AnthropicClaude|Microsoft\\Teams|SquirrelTemp|Discord\\app-|Postman\\app-|GitHubDesktop\\app-|go-build|Microsoft\\OneDrive|Microsoft\\Windows\\Start Menu|Windows\\Recent|Microsoft\\Office\\Recent)\\'
  $recent = foreach ($root in $dropRoots) { foreach ($f in (Get-FilesPruned -Root $root -Depth $FileHuntDepth -Include $exeInc)) {
    if ($f -match $skipRx) { continue }
    try { $fi = [IO.FileInfo]$f } catch { continue }
    if ($fi.LastWriteTime -lt $since -and $fi.CreationTime -lt $since) { continue }
    $sig = ''; if ($fi.Extension -match '(?i)^\.(exe|dll|scr|com|cpl|sys|msi)$') { $sig = Get-SigStatus $f }
    [pscustomobject]@{ Path=$f; Size=$fi.Length; Created=$fi.CreationTime; Modified=$fi.LastWriteTime; Signature=$sig } } }
  $recent = @($recent)
  $r.RecentCount = $recent.Count
  $r.RecentUnsignedBinaries = @($recent | Where-Object { $_.Signature -and $_.Signature -notlike 'Valid*' } | Sort-Object Modified -Descending | Select-Object -First 300)
  $r.RecentScripts = @($recent | Where-Object { -not $_.Signature } | Sort-Object Modified -Descending | Select-Object -First 200)
  foreach ($x in $r.RecentUnsignedBinaries) { if (Test-DropPath $x.Path) { Add-Finding 'High' 'Mã độc' "File thực thi chưa ký mới xuất hiện ở chỗ hay bị thả mã độc: $(Get-LeafName $x.Path)" ("{0} | {1:n0} byte | tạo {2:yyyy-MM-dd HH:mm}" -f $x.Path, $x.Size, $x.Created) 'Ghi SHA256, tra trên VirusTotal bằng hash (không tải file lên). Không chạy file.' -Indicator -Confidence 'Cần phân loại' } }
  foreach ($x in $r.RecentScripts) { if ($x.Path -match '(?i)\\(Windows\\Temp|Users\\Public|PerfLogs|Windows\\Tasks|Windows\\Debug)\\' -and $x.Path -match '(?i)\.(ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf)$') { Add-Finding 'Medium' 'Mã độc' "Script mới trong thư mục hệ thống dùng chung: $(Get-LeafName $x.Path)" "$($x.Path), sửa $($x.Modified)" 'Xem tên/kích thước, không chạy. Xác nhận do bộ cài/quản trị tạo.' -Confidence 'Cần phân loại' } }
  $r.RootDrops = @(foreach ($d in @($env:APPDATA, $env:LOCALAPPDATA, $env:PUBLIC, $env:ProgramData, 'C:\')) { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|ps1|vbs|js|hta|bat|cmd)$' -and $_.Name -notmatch '(?i)^(UniKeyNT|unikey)\.exe$' } | ForEach-Object {
    $sig = Get-SigStatus $_.FullName
    if ($sig -notlike 'Valid*') { Add-Finding 'High' 'Mã độc' "File thực thi chưa ký nằm thẳng ở gốc $d" "$($_.FullName), $($_.Length) byte, sửa $($_.LastWriteTime)" 'Vị trí mã độc hay dùng. Ghi hash, không chạy.' -Indicator -Confidence 'Cần phân loại' }
    [pscustomobject]@{ Path=$_.FullName; Modified=$_.LastWriteTime; Signature=$sig } } })
  $userDocs = @("$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents", "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Pictures", "$env:PUBLIC\Desktop", "$env:PUBLIC\Documents")
  $dbl = @(); $notes = @(); $encCount = 0; $encSamples = @()
  foreach ($root in $userDocs) { foreach ($f in (Get-FilesPruned -Root $root -Depth 4 -Include @('*'))) {
    $n = Get-LeafName $f
    if ($n -match '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rar|7z|mp4|mp3|csv)\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|lnk|pif|cpl|msi|wsf)$' -or $n -match '[\u202E\u200F]') { $dbl += $f }
    if ($n -match $script:RansomNoteRx) { $notes += $f }
    if ($n -match $script:RansomExtRx) { $encCount++; if ($encSamples.Count -lt 10) { $encSamples += $f } }
  } }
  $r.DoubleExtension = $dbl; $r.RansomNotes = $notes; $r.RansomExtCount = $encCount; $r.RansomExtSamples = $encSamples
  if ($dbl.Count) { Add-Finding 'High' 'Mã độc' "$($dbl.Count) file đuôi kép/ký tự đảo chiều (giả làm tài liệu)" (($dbl | Select-Object -First 6) -join ' || ') 'Không mở. Ghi hash, cách ly khi được duyệt.' -Indicator }
  if ($encCount -ge 20) { Add-Finding 'Critical' 'Mã độc' "$encCount file mang đuôi thường gặp của ransomware" (($encSamples | Select-Object -First 5) -join ' || ') 'Có thể đang/đã bị mã hoá. Báo người duyệt NGAY, đề xuất ngắt mạng máy trong vài phút.' -Indicator }
  elseif ($encCount -gt 0) { Add-Finding 'Low' 'Mã độc' "$encCount file có đuôi trùng danh sách ransomware" (($encSamples | Select-Object -First 5) -join ' || ') 'Thường là trùng đuôi hợp lệ (.enc, .crypt, .java…). Xem mẫu để xác nhận.' -Confidence 'Cần phân loại' }
  if ($notes.Count -ge 2) { Add-Finding 'Critical' 'Mã độc' "$($notes.Count) file trông giống thư đòi tiền chuộc" (($notes | Select-Object -First 5) -join ' || ') 'Đọc tên file (không mở link trong file). Nếu đúng: báo người duyệt ngay, cách ly mạng.' -Indicator -Confidence 'Cần xác nhận' }
  $staging = @(foreach ($root in @("$env:SystemRoot\Temp", "$env:LOCALAPPDATA\Temp", "$env:PUBLIC", "$env:ProgramData", 'C:\PerfLogs')) { foreach ($f in (Get-FilesPruned -Root $root -Depth 3 -Include @('*.7z','*.rar','*.zip','*.tar','*.gz','*.cab','*.dmp','*.bak'))) { try { $fi = [IO.FileInfo]$f } catch { continue }
    if ($fi.Length -gt 100MB -and $fi.LastWriteTime -gt $since) { [pscustomobject]@{ Path=$f; SizeMB=[math]::Round($fi.Length / 1MB); Modified=$fi.LastWriteTime } } } })
  $r.StagingArchives = $staging
  if ($staging.Count) { Add-Finding 'Medium' 'Mã độc' "$($staging.Count) file nén/dump lớn mới trong thư mục tạm/dùng chung" (($staging | Select-Object -First 5 | ForEach-Object { "$($_.Path) ($($_.SizeMB) MB)" }) -join ' || ') 'Có thể là dữ liệu gom chờ đẩy ra ngoài, hoặc dump LSASS (.dmp). Xác nhận nguồn gốc, không mở.' -Indicator -Confidence 'Cần phân loại' }
  $lsassDump = @(foreach ($root in @("$env:SystemRoot\Temp", "$env:LOCALAPPDATA\Temp", "$env:PUBLIC", "$env:ProgramData", "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Downloads")) { Get-FilesPruned -Root $root -Depth 3 -Include @('*lsass*','*.dmp','*sam.save*','*system.save*','*ntds*','*.kirbi','*.ccache') | Where-Object { $_ -match '(?i)lsass|sam\.save|system\.save|ntds|\.kirbi$|\.ccache$' } })
  if ($lsassDump.Count) { Add-Finding 'Critical' 'Mã độc' 'Có file dump thông tin đăng nhập (LSASS/SAM/NTDS/Kerberos ticket)' (($lsassDump | Select-Object -First 5) -join ' || ') 'Dấu hiệu đánh cắp mật khẩu. Báo người duyệt ngay; coi mọi mật khẩu đã đăng nhập trên máy là lộ.' -Indicator }
  $r.CredentialDumps = $lsassDump
  [pscustomobject]$r
}

# ================================================================ S16 Tiện ích trình duyệt
Invoke-Section 'S16_TienIchTrinhDuyet' {
  $out = New-Object System.Collections.Generic.List[object]
  $bases = @(@('Chrome', "$env:LOCALAPPDATA\Google\Chrome\User Data"), @('Edge', "$env:LOCALAPPDATA\Microsoft\Edge\User Data"), @('Brave', "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"), @('Opera', "$env:APPDATA\Opera Software\Opera Stable"), @('Vivaldi', "$env:LOCALAPPDATA\Vivaldi\User Data"), @('CocCoc', "$env:LOCALAPPDATA\CocCoc\Browser\User Data"))
  foreach ($b in $bases) {
    if (-not (Test-Path -LiteralPath $b[1])) { continue }
    $profDirs = @(Get-ChildItem -LiteralPath $b[1] -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'Extensions') })
    if (Test-Path -LiteralPath (Join-Path $b[1] 'Extensions')) { $profDirs += Get-Item -LiteralPath $b[1] }
    foreach ($pd in $profDirs) {
      foreach ($ext in @(Get-ChildItem -LiteralPath (Join-Path $pd.FullName 'Extensions') -Directory -ErrorAction SilentlyContinue)) {
        $ver = Get-ChildItem -LiteralPath $ext.FullName -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $ver) { continue }
        $mf = Join-Path $ver.FullName 'manifest.json'; if (-not (Test-Path -LiteralPath $mf)) { continue }
        $m = $null; try { $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json } catch { continue }
        $name = "$($m.name)"
        if ($name -like '__MSG_*') {
          $key = $name.Trim('_').Substring(4)
          foreach ($loc in @("$($m.default_locale)", 'en', 'en_US', 'vi')) { $lf = Join-Path $ver.FullName "_locales\$loc\messages.json"
            if ($loc -and (Test-Path -LiteralPath $lf)) { try { $j = Get-Content -LiteralPath $lf -Raw -Encoding UTF8 | ConvertFrom-Json; $pp = $j.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1; if ($pp) { $name = $pp.Value.message; break } } catch {} } }
        }
        $perms = @($m.permissions) + @($m.host_permissions) + @($m.optional_permissions) | Where-Object { $_ -is [string] }
        $broad = @($perms | Where-Object { $_ -match '(?i)<all_urls>|^\*://\*/|^https?://\*/|^(webRequest|webRequestBlocking|debugger|nativeMessaging|proxy|cookies|management|declarativeNetRequestWithHostAccess|scripting|clipboardRead|history|tabs|downloads|privacy|desktopCapture)$' })
        $store = [bool]$m.update_url -and "$($m.update_url)" -match '(?i)clients2\.google\.com|edge\.microsoft\.com|microsoftedge\.microsoft\.com'
        $o = [pscustomobject]@{ Browser=$b[0]; Profile=$pd.Name; Id=$ext.Name; Name=$name; Version=$ver.Name; FromStore=$store; BroadPerms=($broad -join ','); Installed=$ext.CreationTime }
        if (-not $store -and $ext.Name -notmatch '^(nmmhkkegccagdldgiimedpiccmgmieda|ghbmnnjooekpmoecnnnilnnbdlolhkhi|mhjfbmdgcfjbbpaeojofohoefgiehjai|jmjflgjpcpepeafmmgdpfkogkghcpiha|kfbdpdaobnofkbopebjglnaadopfikhh)$') {
          Add-Finding $(if ($broad.Count) { 'High' } else { 'Medium' }) 'Trình duyệt' "Tiện ích không cài từ store: $name ($($b[0]))" "ID $($ext.Name), quyền: $(Limit-Text ($broad -join ',') 150), cài $($ext.CreationTime)" 'Tiện ích cài ngoài store (sideload) hay là mã độc đánh cắp phiên. Xác nhận người dùng tự cài (dev đang phát triển?).' -Indicator:($broad.Count -gt 0) -Confidence 'Cần xác nhận'
        }
        $out.Add($o)
      }
    }
  }
  $ffRoot = "$env:APPDATA\Mozilla\Firefox\Profiles"
  foreach ($pf in @(Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue)) {
    $ej = Join-Path $pf.FullName 'extensions.json'
    if (Test-Path -LiteralPath $ej) { try { $j = Get-Content -LiteralPath $ej -Raw -Encoding UTF8 | ConvertFrom-Json
      foreach ($ad in @($j.addons)) { if ($ad.type -eq 'extension' -and "$($ad.location)" -in 'app-profile','app-global','app-system-user','app-system-share','app-system-local','winreg-app-user','winreg-app-global') {
        $o = [pscustomobject]@{ Browser='Firefox'; Profile=$pf.Name; Id=$ad.id; Name=$ad.defaultLocale.name; Version=$ad.version; FromStore=("$($ad.signedState)" -in '2','3','4'); BroadPerms=((@($ad.userPermissions.origins) | Where-Object { $_ -match '<all_urls>|\*://\*/' }) -join ','); Installed=$(if ($ad.installDate) { [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$ad.installDate).LocalDateTime }) }
        if ("$($ad.signedState)" -notin '2','3','4') { Add-Finding 'Medium' 'Trình duyệt' "Tiện ích Firefox chưa ký: $($o.Name)" "ID $($ad.id), location $($ad.location)" 'Xác nhận nguồn gốc.' -Confidence 'Cần xác nhận' }
        $out.Add($o) } } } catch {} }
  }
  $out.ToArray()
}

# ================================================================ S17 Mạng tin cậy: hosts, proxy, DNS, chứng chỉ
Invoke-Section 'S17_TinCayMang' {
  $r = [ordered]@{}
  $hp = "$env:SystemRoot\System32\drivers\etc\hosts"
  $r.Hosts = @(Get-Content -LiteralPath $hp -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*[^#\s]' } | ForEach-Object { $_.Trim() })
  $r.HostsModified = (Get-Item -LiteralPath $hp -ErrorAction SilentlyContinue).LastWriteTime
  $hostsBad = @($r.Hosts | Where-Object { $_ -match '(?i)\s(\S*\.)?(microsoft|windowsupdate|windows|update|defender|virustotal|kaspersky|eset|avast|avg|bitdefender|mcafee|norton|symantec|sophos|crowdstrike|sentinelone|malwarebytes|google|gmail|facebook|paypal|bank|vietcombank|techcombank|bidv|vietinbank|agribank|mbbank|tpbank|vpbank|acb|sacombank|momo|zalopay|shopee|lazada|tiki|github|gitlab)\.' -and $_ -notmatch '(?i)^(127\.0\.0\.1|0\.0\.0\.0|::1)\s+.*(kubernetes\.docker\.internal|host\.docker\.internal|gateway\.docker\.internal)' })
  if ($hostsBad.Count) { Add-Finding 'High' 'Mạng' 'File hosts chuyển hướng tên miền nhạy cảm (bảo mật/cập nhật/ngân hàng)' ($hostsBad -join ' || ') 'Chặn cập nhật AV hoặc giả mạo ngân hàng là thủ đoạn quen. Xác nhận ai sửa.' -Indicator }
  $ie = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  $r.Proxy = [pscustomobject]@{ ProxyEnable=(Get-RegVal $ie 'ProxyEnable'); ProxyServer=(Get-RegVal $ie 'ProxyServer'); AutoConfigURL=(Get-RegVal $ie 'AutoConfigURL'); WinHTTP=((netsh winhttp show proxy) -join ' ' -replace '\s+',' '); EnvHttp=$env:HTTP_PROXY; EnvHttps=$env:HTTPS_PROXY; EnvAll=$env:ALL_PROXY }
  if ($r.Proxy.ProxyEnable -eq 1 -or $r.Proxy.AutoConfigURL -or $r.Proxy.WinHTTP -notmatch 'Direct access') { Add-Finding 'Medium' 'Mạng' 'Máy đang dùng proxy/PAC' "ProxyServer=$($r.Proxy.ProxyServer) PAC=$($r.Proxy.AutoConfigURL) WinHTTP=$(Limit-Text $r.Proxy.WinHTTP 120)" 'Xác nhận proxy là của công ty/công cụ dev (Fiddler, Burp…). Proxy lạ = nghe lén lưu lượng.' -Confidence 'Cần xác nhận' }
  $r.DnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { "$($_.InterfaceAlias)=$($_.ServerAddresses -join ',')" })
  $r.DoH = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.ServerAddress) $($_.DohTemplate)" })
  $r.NRPT = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Namespace) -> $($_.NameServers -join ',')" })
  $authThumbs = @{}; foreach ($ac in @(Get-ChildItem Cert:\LocalMachine\AuthRoot -ErrorAction SilentlyContinue)) { $authThumbs[$ac.Thumbprint] = 1 }
  $lmThumbs = @{}; foreach ($lc in @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue)) { $lmThumbs[$lc.Thumbprint] = 1 }
  $r.RootCertsReview = @(foreach ($st in 'Cert:\CurrentUser\Root','Cert:\LocalMachine\Root') { foreach ($ct in @(Get-ChildItem $st -ErrorAction SilentlyContinue)) {
    $inAuth = $authThumbs.ContainsKey($ct.Thumbprint); $userOnly = ($st -like '*CurrentUser*') -and -not $lmThumbs.ContainsKey($ct.Thumbprint)
    $wellKnown = $ct.Subject -match '(?i)Microsoft|DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|AAA Certificate|Entrust|GoDaddy|Go Daddy|Starfield|ISRG|Amazon Root|Google Trust|GTS Root|IdenTrust|Baltimore|QuoVadis|Certum|SSL\.com|Thawte|VeriSign|Symantec|GeoTrust|Buypass|Actalis|SwissSign|HARICA|Hellenic|T-TeleSec|D-TRUST|Telia|SecureTrust|XRamp|Trustwave|Network Solutions|AffirmTrust|emSign|Certigna|OISTE|WISeKey|TWCA|Chunghwa|SECOM|Security Communication|Izenpe|Atos|NetLock|e-Szigno|Microsec|Autoridad|ACCV|Firmaprofesional|ANF|Certainly|TrustAsia|Asseco|Disig|UCA|GDCA|BJCA|CFCA|vTrus|NAVER|LuxTrust|KISA|Hongkong Post|Staat der|Class 3 Public Primary|Copyright \(c\) 1997 Microsoft|Starfield|Comodo|SZAFIR|E-Tugra|TrustCor|Cisco|Apple|IBM'
    if ((-not $inAuth -and -not $wellKnown) -or ($userOnly -and -not $wellKnown)) {
      $o = [pscustomobject]@{ Store=$st; Subject=$ct.Subject; Issuer=$ct.Issuer; NotBefore=$ct.NotBefore; NotAfter=$ct.NotAfter; Thumbprint=$ct.Thumbprint; UserOnly=$userOnly; Expired=($ct.NotAfter -lt (Get-Date)) }
      if (-not $o.Expired) { Add-Finding $(if ($userOnly -or $ct.NotBefore -gt $since) { 'Medium' } else { 'Low' }) 'Mạng' "Chứng chỉ gốc ngoài danh sách Microsoft: $(Limit-Text $ct.Subject 90)" "$st | từ $($ct.NotBefore.ToString('yyyy-MM-dd')) | thumb $($ct.Thumbprint)" 'Chứng chỉ gốc lạ cho phép giải mã HTTPS (MITM). Hợp lệ nếu của Fiddler/Burp/mitmproxy/proxy công ty/VPN. Xác nhận.' -Confidence 'Cần xác nhận' }
      $o } } })
  $r.SuspiciousDnsCache = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $script:AbusedDomainRx } | Select-Object -ExpandProperty Entry -Unique)
  if ($r.SuspiciousDnsCache.Count) { Add-Finding 'Medium' 'Mạng' "Bộ nhớ đệm DNS có $($r.SuspiciousDnsCache.Count) tên miền hay bị lạm dụng (tunnel, paste, IP-check, webhook)" ($r.SuspiciousDnsCache -join ', ') 'Thường do dev dùng (githubusercontent, ngrok…). Không ai nhận = dấu hiệu C2/đẩy dữ liệu. Không truy cập tên miền đó.' -Confidence 'Cần phân loại' }
  $r.NetworkProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" })
  $r.Adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) | $($_.InterfaceDescription) | $($_.Status)" })
  try { $wl = netsh wlan show profiles 2>$null; $names = @($wl | Where-Object { $_ -match '^\s+All User Profile\s*:\s*(.+)$' -or $_ -match '^\s+Hồ sơ.*:\s*(.+)$' } | ForEach-Object { ($_ -split ':', 2)[1].Trim() })
    $r.WiFi = @(foreach ($n in $names) { $o = netsh wlan show profile name="$n" 2>$null; $auth = (($o | Select-String 'Authentication\s*:' | Select-Object -First 1).Line -replace '.*:\s*', ''); $mode = (($o | Select-String 'Connection mode\s*:' | Select-Object -First 1).Line -replace '.*:\s*', '')
      if ($auth -match '(?i)^Open|WEP' -and $mode -match '(?i)automatic|tự động') { Add-Finding 'Low' 'Mạng' "Wi-Fi mở/WEP tự kết nối: $n" "Auth=$auth, Mode=$mode" 'Tắt tự kết nối với mạng Wi-Fi không mã hoá.' }
      "$n | $auth | $mode" }) } catch {}
  [pscustomobject]$r
}

# ================================================================ S18 Cổng điều khiển, Docker, WSL, SSH
Invoke-Section 'S18_BeMatTanCong' {
  $r = [ordered]@{}
  $dbg = @(Get-TcpConn 'Listen' | Where-Object { $_.LocalPort -in 9222..9229 -or $_.LocalPort -in 9230,9333,5858,9229 } | ForEach-Object { $p = $script:ProcById[[int]$_.OwningProcess]; [pscustomobject]@{ Port=$_.LocalPort; Address=$_.LocalAddress; Process=$(if ($p) { $p.Name }); Path=$(if ($p) { "$($p.ExecutablePath)" }) } })
  $r.DebugPorts = $dbg
  foreach ($d in $dbg) {
    $sev = if ($d.Address -match '^(127\.|::1)') { 'Medium' } else { 'High' }
    Add-Finding $sev 'Bề mặt tấn công' "Cổng gỡ lỗi $($d.Port) đang mở bởi $($d.Process)" "$($d.Address):$($d.Port), $($d.Path)" 'Cổng DevTools/Node inspector cho phép điều khiển trình duyệt/tiến trình (kể cả phiên đăng nhập). Chỉ bật khi dùng công cụ tự động hoá, dùng profile riêng.'
  }
  $rdArgs = @($script:ProcById.Values | Where-Object { "$($_.CommandLine)" -match '(?i)--remote-debugging-port|--inspect(-brk)?=0\.0\.0\.0' } | ForEach-Object { "$($_.Name) PID $($_.ProcessId)" })
  $r.RemoteDebugCmdline = $rdArgs
  $r.DockerApiTcp = [bool](Get-TcpConn 'Listen' | Where-Object { $_.LocalPort -in 2375,2376 })
  if ($r.DockerApiTcp) { Add-Finding 'High' 'Bề mặt tấn công' 'Docker API mở trên TCP 2375/2376' 'Ai vào được cổng này chạy được container với quyền host' 'Tắt "Expose daemon on tcp://localhost:2375" hoặc bật TLS.' }
  $r.WSL = @(if (Test-Path -LiteralPath "$env:windir\System32\wsl.exe") { try { (& "$env:windir\System32\wsl.exe" -l -v 2>$null) | ForEach-Object { $_ -replace "`0", '' } | Where-Object { $_.Trim() } } catch { @() } })
  $sshd = Get-Service sshd -ErrorAction SilentlyContinue; $r.Sshd = if ($sshd) { "$($sshd.Status)/$($sshd.StartType)" } else { 'not installed' }
  $ak = "$env:USERPROFILE\.ssh\authorized_keys"; $aak = "$env:ProgramData\ssh\administrators_authorized_keys"
  $r.AuthorizedKeys = if (Test-Path -LiteralPath $ak) { @(Get-Content -LiteralPath $ak | Where-Object { $_ -match '^\s*(ssh-|ecdsa-|sk-)' }).Count } else { 0 }
  $r.AdminAuthorizedKeys = if (Test-Path -LiteralPath $aak) { @(Get-Content -LiteralPath $aak -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*(ssh-|ecdsa-|sk-)' }).Count } else { 0 }
  if ($sshd -and ($r.AuthorizedKeys -gt 0 -or $r.AdminAuthorizedKeys -gt 0)) { Add-Finding 'Medium' 'Truy cập từ xa' "sshd đang cài và có $($r.AuthorizedKeys + $r.AdminAuthorizedKeys) khoá được phép đăng nhập" "authorized_keys=$($r.AuthorizedKeys), administrators_authorized_keys=$($r.AdminAuthorizedKeys)" 'Xác nhận từng khoá (comment ở cuối dòng). Khoá lạ = cửa hậu.' }
  $r.WinRMListeners = @(try { (winrm enumerate winrm/config/listener 2>$null) -join ' ' } catch { '' })
  $r.HyperV = (Get-Service vmms -ErrorAction SilentlyContinue).Status
  [pscustomobject]$r
}

# ================================================================ S19 Vệ sinh bí mật (KHÔNG in giá trị)
Invoke-Section 'S19_BiMat' {
  if ($SkipSecrets) { Add-Unchecked 'Vệ sinh bí mật' 'Bỏ qua do -SkipSecrets'; return 'skipped' }
  $r = [ordered]@{}
  $r.SshKeys = @(foreach ($f in @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.ssh" -File -Force -ErrorAction SilentlyContinue)) {
    if ($f.Name -match '\.pub$|known_hosts|^config$|authorized_keys') { continue }
    $c = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
    if ($c -match 'PRIVATE KEY' -or $c -match 'PuTTY-User-Key-File') {
      $enc = $false
      if ($c -match 'ENCRYPTED' -or $c -match '(?m)^Encryption:\s*(?!none)') { $enc = $true }
      elseif ($c -match 'OPENSSH PRIVATE KEY') { try { $b64 = (($c -split "`n" | Where-Object { $_ -notmatch '-----' }) -join '').Trim(); $bytes = [Convert]::FromBase64String($b64); $head = [Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min(64, $bytes.Length)); $enc = $head -notmatch 'none' } catch {} }
      if (-not $enc) { Add-Finding 'Medium' 'Bí mật' "Khoá SSH riêng không có passphrase: $($f.Name)" "$($f.FullName), sửa $($f.LastWriteTime)" 'Đặt passphrase (ssh-keygen -p -f <file>) hoặc dùng ssh-agent/Windows Hello. Mã độc đọc được là dùng được ngay.' }
      [pscustomobject]@{ File=$f.Name; HasPassphrase=$enc; Modified=$f.LastWriteTime }
    } })
  $credFiles = '.aws\credentials','.aws\config','.azure\accessTokens.json','.azure\msal_token_cache.json','.azure\msal_token_cache.bin','.kube\config','.docker\config.json','.npmrc','.yarnrc','.yarnrc.yml','.pypirc','.git-credentials','.netrc','_netrc','.config\gh\hosts.yml','.m2\settings.xml','.m2\settings-security.xml','.gradle\gradle.properties','.pgpass','AppData\Roaming\postgresql\pgpass.conf','.my.cnf','.boto','.config\gcloud\credentials.db','.config\gcloud\application_default_credentials.json','.terraform.d\credentials.tfrc.json','.vault-token','.claude\.credentials.json','.codex\auth.json','.gemini\oauth_creds.json','.config\rclone\rclone.conf','AppData\Roaming\rclone\rclone.conf','AppData\Roaming\FileZilla\sitemanager.xml','AppData\Roaming\FileZilla\recentservers.xml','AppData\Roaming\WinSCP.ini','AppData\Roaming\MobaXterm\MobaXterm.ini'
  $r.CredFilesPresent = @(foreach ($cf in $credFiles) { $p = Join-Path $env:USERPROFILE $cf; if (Test-Path -LiteralPath $p) {
    $plain = $false
    if ($cf -match '\.git-credentials$') { $plain = $true }
    elseif ($cf -match 'FileZilla\\(sitemanager|recentservers)\.xml$') { $plain = [bool](Select-String -LiteralPath $p -Pattern '<Pass encoding="base64"' -Quiet) }
    elseif ($cf -match '\.docker\\config\.json$') { $plain = [bool](Select-String -LiteralPath $p -Pattern '"auth"\s*:\s*"[A-Za-z0-9+/=]{8,}' -Quiet) }
    elseif ($cf -match '\.m2\\settings\.xml$') { $plain = [bool](Select-String -LiteralPath $p -Pattern '<password>(?!\{)[^<]{3,}</password>' -Quiet) }
    elseif ($cf -match '\.npmrc$|\.pypirc$|\.netrc$|_netrc$|\.pgpass|pgpass\.conf|\.aws\\credentials|rclone\.conf|\.vault-token|\.boto|\.my\.cnf') { $plain = [bool](Select-String -LiteralPath $p -Pattern '(?i)(_authToken|password|passwd|aws_secret_access_key|secret|token|pass\s*=)' -Quiet) }
    if ($plain) { Add-Finding 'Medium' 'Bí mật' "File cấu hình chứa thông tin đăng nhập dạng rõ: ~\$cf" 'Chỉ kiểm sự có mặt của mẫu, không đọc/in giá trị' 'Chuyển sang credential store (docker credsStore, Maven password mã hoá, git credential manager…). Đổi bí mật nếu máy nghi bị chiếm.' }
    [pscustomobject]@{ File="~\$cf"; PlaintextLikely=$plain } } })
  $r.GitCredentialHelper = "$(git config --global --get credential.helper 2>$null)"
  if ($r.GitCredentialHelper -match '(?i)^store') { Add-Finding 'Medium' 'Bí mật' 'Git lưu token dạng rõ (credential.helper=store)' "~\.git-credentials" 'Dùng Git Credential Manager (credential.helper=manager).' }
  $r.CmdkeyCount = @((cmdkey /list) -match '(?i)Target:|Đích:').Count
  if ($r.CmdkeyCount -gt 20) { Add-Finding 'Low' 'Bí mật' "$($r.CmdkeyCount) thông tin đăng nhập lưu trong Windows Credential Manager" 'cmdkey /list (chỉ đếm)' 'Xoá mục không còn dùng trong Credential Manager.' }
  $r.EnvSecretNames = @(foreach ($sc in 'User','Machine') { foreach ($k in ([Environment]::GetEnvironmentVariables($sc)).Keys) { if ($k -match '(?i)key|token|secret|pass|pwd|cred|auth') { "[$sc] $k" } } })
  if ($r.EnvSecretNames.Count) { Add-Finding 'Low' 'Bí mật' "$($r.EnvSecretNames.Count) biến môi trường cố định có tên giống bí mật" ($r.EnvSecretNames -join ', ') 'Mọi tiến trình đều đọc được biến môi trường. Chuyển sang secret manager nếu là bí mật thật.' }
  $h = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if (Test-Path -LiteralPath $h) {
    $t = Get-Content -LiteralPath $h -ErrorAction SilentlyContinue
    $pats = [ordered]@{ 'Tải/chạy từ mạng'='(?i)downloadstring|downloadfile|invoke-webrequest.*\|\s*iex|iwr .*\|\s*iex|curl .*\|\s*(sh|bash|iex)'; 'Base64/-enc'='(?i)frombase64string|\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}'; 'Sửa Defender'='(?i)set-mppreference|add-mppreference|-exclusionpath'; 'Xoá log/shadow'='(?i)wevtutil\s+cl|clear-eventlog|vssadmin\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled'; 'Tạo user/thêm admin'='(?i)net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators\s+\S+\s+/add|new-localuser'; 'Mật khẩu trong lệnh'='(?i)(password|passwd|pwd|-p)\s*[=: ]\s*\S{4,}|convertto-securestring\s+.*-asplaintext'; 'Token/khoá API'='(?i)(ghp_|github_pat_|glpat-|xox[bap]-|sk-[a-z0-9]{10}|AKIA[0-9A-Z]{12}|AIza[0-9A-Za-z_-]{20})' }
    $hh = [ordered]@{}
    foreach ($pk in @($pats.Keys)) { $rx = $pats[$pk]; $n = 0; foreach ($line in $t) { if ($line -match $rx) { $n++ } }; $hh[$pk] = $n }
    $r.PsHistory = [pscustomobject]@{ Lines=@($t).Count; Counts=[pscustomobject]$hh }
    $cnt = $r.PsHistory.Counts
    if ($cnt.'Sửa Defender' -or $cnt.'Xoá log/shadow' -or $cnt.'Tạo user/thêm admin') { Add-Finding 'Medium' 'Mã độc' 'Lịch sử PowerShell có lệnh sửa Defender/xoá log/tạo user' "Sửa Defender=$($cnt.'Sửa Defender'), Xoá log/shadow=$($cnt.'Xoá log/shadow'), Tạo user=$($cnt.'Tạo user/thêm admin')" 'Người dùng tự đọc file lịch sử để xác nhận (không chép nội dung vào báo cáo).' -Confidence 'Cần xác nhận' }
    if ($cnt.'Mật khẩu trong lệnh' -or $cnt.'Token/khoá API') { Add-Finding 'Medium' 'Bí mật' 'Lịch sử PowerShell chứa mật khẩu/token dạng rõ' "Mật khẩu=$($cnt.'Mật khẩu trong lệnh'), token=$($cnt.'Token/khoá API') dòng" 'Xoá các dòng đó khỏi ConsoleHost_history.txt và đổi bí mật liên quan.' }
  }
  $roots = @($SecretRoots); if (-not $SecretRoots) { $roots = @("$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents", "$env:USERPROFILE\Downloads") }
  $inc = @('.env','.env.*','*.env','*.pem','*.key','*.pfx','*.p12','*.ppk','*.kdbx','*.ovpn','*.jks','*.keystore','id_rsa','id_ed25519','id_ecdsa','credentials.json','credentials.csv','service-account*.json','*accessKeys.csv','*.rdp','*.sqlite-wal','secrets.y*ml','appsettings.*.json','web.config','wp-config.php')
  $hits = @(foreach ($rt in $roots) { Get-FilesPruned -Root $rt -Depth $SecretDepth -Include $inc })
  $r.SecretFileRoots = $roots
  $r.SecretFileCounts = @($hits | Group-Object { ([IO.Path]::GetExtension($_)).ToLower() } | Sort-Object Count -Descending | ForEach-Object { "$(if ($_.Name) { $_.Name } else { '(không đuôi)' })=$($_.Count)" })
  $r.SecretFileSamples = @($hits | Where-Object { $_ -match '(?i)\.(pem|key|pfx|p12|ppk|kdbx|ovpn|jks|keystore)$|id_rsa$|id_ed25519$|credentials\.(json|csv)$|accessKeys\.csv$' } | Select-Object -First 40)
  if ($hits.Count) { Add-Finding 'Info' 'Bí mật' "$($hits.Count) file có thể chứa bí mật (.env, khoá, chứng chỉ, cấu hình)" ($r.SecretFileCounts -join ', ') 'Đây là danh sách cần bảo vệ/đổi nếu máy bị chiếm. Không chép nội dung. Khoá/chứng chỉ nên nằm trong vault, không để ở Downloads/Desktop.' }
  [pscustomobject]$r
}

# ================================================================ S20 Lịch sử chạy chương trình (UserAssist)
Invoke-Section 'S20_UserAssist' {
  $ua = @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist' -ErrorAction SilentlyContinue | ForEach-Object {
    $k = Get-Item "$($_.PSPath)\Count" -ErrorAction SilentlyContinue
    if ($k) { foreach ($v in $k.GetValueNames()) { $b = $k.GetValue($v)
      if ($b -is [byte[]] -and $b.Length -ge 68) { $ft = [BitConverter]::ToInt64($b, 60); if ($ft -gt 0) { [pscustomobject]@{ Last=[DateTime]::FromFileTime($ft); Count=[BitConverter]::ToInt32($b, 4); Path=(ConvertFrom-Rot13 $v) } } } } } })
  $risky = @($ua | Where-Object { $_.Path -match '(?i)\\(temp|downloads|users\\public|appdata\\local\\temp|\$recycle)\\' -or $_.Path -match $script:HackToolRx } | Sort-Object Last -Descending)
  $uaSeen = @{}
  foreach ($x in ($risky | Where-Object { $_.Path -match $script:HackToolRx -and $_.Path -notmatch '(?i)anydesk|filezilla|winscp|7-?zip|systeminformer|processhacker' } | Select-Object -First 40)) {
    $leafKey = ([regex]::Match($x.Path, $script:HackToolRx).Value).ToLower(); if ($uaSeen.ContainsKey($leafKey)) { continue }; $uaSeen[$leafKey] = 1
    Add-Finding 'Medium' 'Mã độc' "Từng chạy chương trình trùng tên công cụ tấn công: $(Get-LeafName $x.Path)" ("{0:yyyy-MM-dd HH:mm} x{1} {2}" -f $x.Last, $x.Count, $x.Path) 'Xác nhận là công cụ của người dùng (pentest/quản trị).' -Confidence 'Cần xác nhận' }
  [pscustomobject]@{ Recent=@($ua | Sort-Object Last -Descending | Select-Object -First 60); FromRiskyFolders=@($risky | Select-Object -First 80) }
}

# ================================================================ S21 Phần cần admin
Invoke-Section 'S21_CanAdmin' {
  if (-not $script:IsAdmin) {
    foreach ($i in 'Log Security (4624/4625/4648/4672/4688/4697/4698/4720/4728/4732/4756/1102/4719)','Prefetch','Secure Boot','Get-BitLockerVolume','Danh sách loại trừ Defender','auditpol','Run key của user khác (HKU)','C:\Windows\Temp (đọc đầy đủ)','C:\Windows\System32\Tasks (XML tác vụ)') { Add-Unchecked $i 'Cần chạy bằng PowerShell "Run as administrator"' }
    return 'Không có quyền admin: phần này được bỏ qua.'
  }
  $r = [ordered]@{}
  $sec = 'Security'
  $f4625 = @(Get-Events $sec 4625 $since 5000)
  $r.FailedLogonCount = $f4625.Count
  $r.FailedLogonTopSources = @($f4625 | ForEach-Object { $d = Get-EvtData $_; "$($d.IpAddress)|$($d.TargetUserName)" } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Name) x$($_.Count)" })
  if ($f4625.Count -gt 50) { Add-Finding 'Medium' 'Tài khoản' "$($f4625.Count) lần đăng nhập sai trong $Days ngày" (($r.FailedLogonTopSources | Select-Object -First 6) -join '; ') 'Nguồn IP lạ/nhiều tài khoản = dò mật khẩu. Kiểm cổng nào đang mở (RDP/SMB) ra ngoài.' }
  $r.NetworkLogons = @(Get-Events $sec 4624 $since 5000 | ForEach-Object { $d = Get-EvtData $_; if ($d.LogonType -in '3','10' -and $d.IpAddress -and $d.IpAddress -notmatch '^(-|::1|127\.|fe80)') { [pscustomobject]@{ Time=$_.TimeCreated; Type=$d.LogonType; User="$($d.TargetDomainName)\$($d.TargetUserName)"; Ip=$d.IpAddress; Process=$d.ProcessName; Auth=$d.AuthenticationPackageName } } } | Select-Object -First 400)
  $rdp = @($r.NetworkLogons | Where-Object { $_.Type -eq '10' })
  foreach ($g in ($rdp | Group-Object Ip)) { $pubTag = ''; if (Test-PublicIP $g.Name) { $pubTag = ' (IP PUBLIC)' }
    Add-Finding $(if ($pubTag) { 'High' } else { 'Medium' }) 'Tài khoản' "Đăng nhập RDP từ $($g.Name)$pubTag" "$($g.Count) lần, user: $((($g.Group | Select-Object -ExpandProperty User -Unique) -join ', ')), gần nhất $(($g.Group | Sort-Object Time -Descending | Select-Object -First 1).Time)" 'Xác nhận người và IP. RDP từ IP public = rất đáng ngờ.' -Indicator:([bool]$pubTag) }
  $ntlmPub = @($r.NetworkLogons | Where-Object { $_.Type -eq '3' -and (Test-PublicIP $_.Ip) })
  if ($ntlmPub.Count) { Add-Finding 'High' 'Tài khoản' "Đăng nhập mạng (SMB/WinRM) thành công từ IP public: $($ntlmPub.Count) lần" (($ntlmPub | Select-Object -First 5 | ForEach-Object { "$($_.Time) $($_.User) $($_.Ip)" }) -join ' || ') 'Máy đang lộ SMB/WinRM ra Internet hoặc qua VPN. Kiểm ngay.' -Indicator }
  $r.ExplicitCred4648 = @(Get-Events $sec 4648 $since 500 | ForEach-Object { $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Subject=$d.SubjectUserName; Target="$($d.TargetDomainName)\$($d.TargetUserName)"; Server=$d.TargetServerName; Process=$d.ProcessName } } | Where-Object { $_.Server -and $_.Server -notmatch '^(localhost|127\.0\.0\.1|-)$' } | Select-Object -First 200)
  $crit = @{ '1102'='Log Security bị xoá'; '4719'='Chính sách audit bị đổi'; '4720'='Tạo tài khoản mới'; '4722'='Bật tài khoản'; '4724'='Đặt lại mật khẩu'; '4728'='Thêm vào nhóm global'; '4732'='Thêm vào nhóm cục bộ (Administrators…)'; '4756'='Thêm vào nhóm universal'; '4697'='Cài service'; '4698'='Tạo tác vụ hẹn giờ'; '4702'='Sửa tác vụ hẹn giờ'; '4657'='Sửa registry được audit'; '5136'='Sửa đối tượng AD' }
  $r.CriticalEvents = @(Get-Events $sec ([int[]]@($crit.Keys)) $since 1000 | ForEach-Object { $d = Get-EvtData $_
    [pscustomobject]@{ Time=$_.TimeCreated; Id=$_.Id; What=$crit["$($_.Id)"]; Subject=$d.SubjectUserName; Target="$($d.TargetUserName)$($d.MemberName)"; Extra=(Limit-Text (Protect-Secret "$($d.TaskName)$($d.ServiceName)$($d.ServiceFileName)") 200) } })
  foreach ($g in ($r.CriticalEvents | Group-Object Id)) {
    $sev = switch ([int]$g.Name) { 1102 { 'Critical' } 4719 { 'High' } 4720 { 'High' } 4732 { 'High' } 4728 { 'High' } 4756 { 'High' } 4697 { 'Medium' } 4698 { 'Medium' } default { 'Low' } }
    Add-Finding $sev 'Tài khoản' "$($crit["$($g.Name)"]) ($($g.Name)): $($g.Count) sự kiện" (($g.Group | Select-Object -First 5 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1} → {2} {3}' -f $_.Time, $_.Subject, $_.Target, $_.Extra }) -join ' || ') 'Đối chiếu từng sự kiện với thao tác đã biết của quản trị viên/bộ cài.' -Indicator:($sev -in 'Critical','High') -Confidence 'Cần đối chiếu'
  }
  $p4688 = @(Get-Events $sec 4688 $since 20000)
  $r.ProcessCreationAudit = if ($p4688.Count) { 'bật' } else { 'không có sự kiện (chưa bật audit Process Creation?)' }
  $r.Suspicious4688 = @($p4688 | ForEach-Object { $d = Get-EvtData $_; $child = Get-LeafName "$($d.NewProcessName)"; $par = Get-LeafName "$($d.ParentProcessName)"
    if (($par -match $script:WebParentRx -and $child -match $script:ShellChildRx) -or ("$($d.CommandLine)" -match $script:PsBadRx) -or ($child -match $script:LolbinRx -and "$($d.CommandLine)" -match $script:LolArgRx) -or ("$($d.NewProcessName)" -match $script:HackToolRx)) {
      [pscustomobject]@{ Time=$_.TimeCreated; Parent=$par; Child=$child; User=$d.SubjectUserName; Cmd=(Limit-Text (Protect-Secret "$($d.CommandLine)") 300) } } } | Select-Object -First 200)
  if ($r.Suspicious4688.Count) { Add-Finding 'High' 'Mã độc' "$($r.Suspicious4688.Count) lần tạo tiến trình đáng ngờ trong log 4688" (($r.Suspicious4688 | Select-Object -First 5 | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1} → {2}' -f $_.Time, $_.Parent, $_.Child }) -join ' || ') 'Dựng dòng thời gian từ các sự kiện này. Không chạy lại lệnh.' -Indicator -Confidence 'Cần phân loại' }
  $r.Prefetch = @(Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 150 | ForEach-Object { [pscustomobject]@{ Name=$_.Name; LastRun=$_.LastWriteTime; FirstSeen=$_.CreationTime } })
  $pfBad = @($r.Prefetch | Where-Object { $_.Name -match $script:HackToolRx -and $_.Name -notmatch '(?i)^(7Z|7ZG|7ZFM|FILEZILLA|WINSCP|ANYDESK|SYSTEMINFORMER|PROCESSHACKER)' -and $_.LastRun -gt $since })
  if ($pfBad.Count) { Add-Finding 'High' 'Mã độc' "Prefetch cho thấy từng chạy công cụ tấn công/đẩy dữ liệu" (($pfBad | Select-Object -First 8 | ForEach-Object { '{0} ({1:yyyy-MM-dd HH:mm})' -f $_.Name, $_.LastRun }) -join '; ') 'Xác nhận với người dùng/quản trị. Không ai nhận: dựng dòng thời gian quanh các mốc này.' -Indicator -Confidence 'Cần xác nhận' }
  try { $r.SecureBoot = Confirm-SecureBootUEFI -ErrorAction Stop; if (-not $r.SecureBoot) { Add-Finding 'Medium' 'Cấu hình' 'Secure Boot đang tắt' 'Confirm-SecureBootUEFI=False' 'Bật Secure Boot trong UEFI (chống bootkit).' } } catch { $r.SecureBoot = 'n/a (BIOS legacy hoặc không hỗ trợ)' }
  $r.BitLocker = @(try { Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { "$($_.MountPoint) $($_.ProtectionStatus) $($_.VolumeStatus) $($_.EncryptionPercentage)%" } } catch { @() })
  $r.AuditPolicy = @(auditpol /get /category:* 2>$null | Where-Object { $_ -match '(?i)Logon|Process Creation|Account Management|Security Group|Other Object|Scheduled|Audit Policy Change' } | ForEach-Object { $_.Trim() })
  $hkuRuns = @(); foreach ($u in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
    foreach ($sub in 'Software\Microsoft\Windows\CurrentVersion\Run','Software\Microsoft\Windows\CurrentVersion\RunOnce') { foreach ($v in (Get-RegValues "Registry::HKEY_USERS\$($u.PSChildName)\$sub")) {
      $exe = Resolve-SysPath (Get-ExePathFromCommand $v.Value); $hkuRuns += [pscustomobject]@{ SID=$u.PSChildName; Name=$v.Name; Command=(Protect-Secret $v.Value) }
      if (Test-DropPath $exe) { Add-Finding 'High' 'Bám trụ' "Run key của user $($u.PSChildName) trỏ tới thư mục tạm: $($v.Name)" (Limit-Text (Protect-Secret $v.Value) 200) 'Nghi bám trụ ở hồ sơ user khác.' -Indicator } } } }
  $r.HkuRun = $hkuRuns
  $r.TasksXmlRecent = @(Get-ChildItem "$env:SystemRoot\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $since } | Sort-Object LastWriteTime -Descending | Select-Object -First 60 | ForEach-Object { "{0:yyyy-MM-dd HH:mm} {1}" -f $_.LastWriteTime, ($_.FullName -replace '^.*\\System32\\Tasks', '') })
  [pscustomobject]$r
}

# ================================================================ S22 Defender scan
Invoke-Section 'S22_DefenderScan' {
  if ($DefenderScan -eq 'None') { Add-Unchecked 'Defender scan' 'Bỏ qua do -DefenderScan None'; return 'skipped' }
  $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
  if (-not (Test-Path -LiteralPath $mp)) { Add-Unchecked 'Defender scan' 'Không có MpCmdRun.exe'; return 'no MpCmdRun' }
  $t0 = Get-Date; $log = @()
  switch ($DefenderScan) {
    'Quick' { Write-ActionLog 'Defender Quick Scan (có thể tự cách ly theo chính sách sẵn có)'; $log += & $mp -Scan -ScanType 1 2>&1 }
    'Full'  { Write-ActionLog 'Defender Full Scan (lâu; có thể tự cách ly theo chính sách sẵn có)'; $log += & $mp -Scan -ScanType 2 2>&1 }
    'Custom' {
      $paths = @($CustomScanPaths); if (-not $CustomScanPaths) { $paths = @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents", "$env:APPDATA", "$env:LOCALAPPDATA\Temp", "$env:LOCALAPPDATA\Programs", "$env:PUBLIC", "$env:ProgramData") }
      foreach ($p in $paths) { if (Test-Path -LiteralPath $p) { Write-ActionLog "Defender Custom Scan -DisableRemediation: $p"; $log += "== $p"; $log += & $mp -Scan -ScanType 3 -File $p -DisableRemediation 2>&1 } }
    }
  }
  $det = @(Get-Events 'Microsoft-Windows-Windows Defender/Operational' @(1006,1116) $t0.AddSeconds(-5) 200 | ForEach-Object { $d = Get-EvtData $_; [pscustomobject]@{ Time=$_.TimeCreated; Threat=$d.'Threat Name'; Path=$d.Path; Severity=$d.'Severity Name' } })
  if ($det.Count) { Add-Finding 'Critical' 'Mã độc' "Defender scan lần này phát hiện $($det.Count) mối đe doạ" (($det | Select-Object -First 8 | ForEach-Object { "$($_.Threat) | $($_.Path)" }) -join ' || ') 'Phân loại từng mục (file người dùng tự để hay mã độc thật). Mã độc thật: báo người duyệt ngay.' -Indicator -Confidence 'Cần phân loại' }
  [pscustomobject]@{ Mode=$DefenderScan; Started=$t0; Ended=(Get-Date); Output=@($log | ForEach-Object { "$_" } | Where-Object { $_ -match '\S' } | Select-Object -Last 80); Detections=$det }
}

# ================================================================ Báo cáo
$script:EndTime = Get-Date
Write-ActionLog 'Ghi findings.json, unchecked.json, report.html'
$sevOrder = @{ Critical=0; High=1; Medium=2; Low=3; Info=4 }
$sorted = @($script:Findings | Sort-Object @{ e={ $sevOrder[$_.Severity] } }, Category, Title)
ConvertTo-Json -InputObject $sorted -Depth 4 | Out-File -LiteralPath (Join-Path $OutDir 'findings.json') -Encoding utf8
ConvertTo-Json -InputObject $script:Unchecked.ToArray() -Depth 3 | Out-File -LiteralPath (Join-Path $OutDir 'unchecked.json') -Encoding utf8

function ConvertTo-HtmlText([string]$s) { [System.Net.WebUtility]::HtmlEncode("$s") }
$label = @{ Critical='Khẩn'; High='Cao'; Medium='Trung bình'; Low='Thấp'; Info='Thông tin' }
$cls   = @{ Critical='t-crit'; High='t-high'; Medium='t-med'; Low='t-low'; Info='t-info' }
$cnt = @{}; foreach ($k in $label.Keys) { $cnt[$k] = @($sorted | Where-Object { $_.Severity -eq $k }).Count }
$ind = @($sorted | Where-Object { $_.Indicator })
$indCrit = @($ind | Where-Object { $_.Severity -eq 'Critical' })
$indHigh = @($ind | Where-Object { $_.Severity -eq 'High' })
if ($indCrit.Count) { $verdict = 'KHẨN: có dấu hiệu bị xâm nhập hoặc mã độc đang hoạt động'; $vcls = 'v-crit' }
elseif ($indHigh.Count) { $verdict = 'NGHI NGỜ: có dấu hiệu cần phân loại ngay'; $vcls = 'v-high' }
else { $verdict = 'Chưa thấy dấu hiệu xâm nhập ở các hạng mục đã kiểm'; $vcls = 'v-ok' }
$sb = New-Object System.Text.StringBuilder
$si = $script:SysInfo
[void]$sb.Append(@"
<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DeepScan $(ConvertTo-HtmlText $env:COMPUTERNAME) $($script:StartTime.ToString('yyyy-MM-dd HH:mm'))</title>
<style>
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--muted:#5f6368;--line:#e3e3df;--crit:#fff;--crit-bg:#b3261e;--high:#b3261e;--high-bg:#fdecea;--med:#a35a00;--med-bg:#fff4e0;--low:#3b5b8c;--low-bg:#eaf1fb;--info:#555;--info-bg:#efefef;--ok:#1e7a3c;--ok-bg:#e8f5ec}
@media (prefers-color-scheme:dark){:root{--bg:#161617;--card:#1f1f21;--ink:#ececec;--muted:#a4a4a8;--line:#333336;--high:#ff8a80;--high-bg:#3a1d1b;--med:#ffc061;--med-bg:#3a2c14;--low:#9cc0ff;--low-bg:#1b2738;--info:#bbb;--info-bg:#2a2a2c;--ok:#7ad69a;--ok-bg:#16301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14.5px/1.55 "Segoe UI",system-ui,Roboto,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 22px 60px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.stat .n{font-size:26px;font-weight:650}.stat .l{color:var(--muted);font-size:12.5px}
.verdict{padding:13px 16px;border-radius:8px;margin-top:14px;border-left:5px solid}.v-ok{background:var(--ok-bg);border-color:var(--ok)}.v-high{background:var(--high-bg);border-color:var(--high)}.v-crit{background:var(--crit-bg);color:#fff;border-color:#000}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:13.5px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:600;font-size:12.5px}
.tag{display:inline-block;font-size:11.5px;font-weight:650;padding:2px 8px;border-radius:999px;white-space:nowrap}
.t-crit{color:var(--crit);background:var(--crit-bg)}.t-high{color:var(--high);background:var(--high-bg)}.t-med{color:var(--med);background:var(--med-bg)}.t-low{color:var(--low);background:var(--low-bg)}.t-info{color:var(--info);background:var(--info-bg)}
.ind{font-size:11px;font-weight:700;color:var(--high)}code,pre{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px}
pre{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;max-height:520px;white-space:pre-wrap;word-break:break-all}
details{margin:6px 0}summary{cursor:pointer;font-weight:600}.ev{word-break:break-word}
</style></head><body><div class="wrap">
<h1>Báo cáo quét sâu (tự động) – $(ConvertTo-HtmlText $si.Host)</h1>
<div class="muted">$(ConvertTo-HtmlText $si.OS) $(ConvertTo-HtmlText $si.DisplayVersion) build $(ConvertTo-HtmlText $si.Build) · $(ConvertTo-HtmlText $si.Role) · user $(ConvertTo-HtmlText $si.User) · admin: $($script:IsAdmin) · nhìn lại $Days ngày</div>
<div class="muted">Bắt đầu $($script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')) – kết thúc $($script:EndTime.ToString('yyyy-MM-dd HH:mm:ss')) (giờ máy, $(ConvertTo-HtmlText $si.TimeZone)) · Thư mục kết quả: <code>$(ConvertTo-HtmlText $OutDir)</code></div>
<div class="verdict $vcls"><b>$verdict.</b> Đây là kết quả tự động: mọi mục cần được trợ lý/kỹ sư phân loại (lành tính đã biết hay đáng ngờ) trước khi kết luận. Mục "Chưa kiểm được" không phải là sạch.</div>
<div class="grid">
<div class="stat"><div class="n" style="color:var(--high)">$($cnt.Critical)</div><div class="l">Khẩn</div></div>
<div class="stat"><div class="n" style="color:var(--high)">$($cnt.High)</div><div class="l">Cao</div></div>
<div class="stat"><div class="n" style="color:var(--med)">$($cnt.Medium)</div><div class="l">Trung bình</div></div>
<div class="stat"><div class="n" style="color:var(--low)">$($cnt.Low)</div><div class="l">Thấp</div></div>
<div class="stat"><div class="n">$($ind.Count)</div><div class="l">Dấu hiệu xâm nhập cần phân loại</div></div>
<div class="stat"><div class="n">$($script:Unchecked.Count)</div><div class="l">Hạng mục chưa kiểm được</div></div>
</div>
<h2>Phát hiện</h2><table><tr><th style="width:90px">Mức</th><th style="width:110px">Nhóm</th><th style="width:26%">Vấn đề</th><th>Bằng chứng</th><th style="width:26%">Khuyến nghị</th></tr>
"@)
foreach ($f in $sorted) {
  [void]$sb.Append("<tr><td><span class='tag $($cls[$f.Severity])'>$($label[$f.Severity])</span>$(if ($f.Indicator) { "<div class='ind'>dấu hiệu</div>" })</td><td>$(ConvertTo-HtmlText $f.Category)</td><td><b>$(ConvertTo-HtmlText $f.Title)</b><div class='muted' style='font-size:12px'>$(ConvertTo-HtmlText $f.Confidence)</div></td><td class='ev'>$(ConvertTo-HtmlText $f.Evidence)</td><td>$(ConvertTo-HtmlText $f.Recommendation)</td></tr>")
}
[void]$sb.Append('</table><h2>Chưa kiểm được</h2><table><tr><th>Hạng mục</th><th>Lý do</th></tr>')
foreach ($u in $script:Unchecked) { [void]$sb.Append("<tr><td>$(ConvertTo-HtmlText $u.Item)</td><td>$(ConvertTo-HtmlText $u.Reason)</td></tr>") }
[void]$sb.Append('</table><h2>Dữ liệu thô theo hạng mục</h2><p class="muted">Đã che bí mật trong dòng lệnh. File JSON đầy đủ nằm trong thư mục <code>raw\</code>.</p>')
foreach ($k in $script:Raw.Keys) {
  $json = ''; try { $json = ConvertTo-Json -InputObject @($script:Raw[$k]) -Depth 4 } catch { $json = "$($script:Raw[$k])" }
  if ($json.Length -gt 150000) { $json = $json.Substring(0, 150000) + "`n… (cắt bớt, xem raw\$k.json)" }
  [void]$sb.Append("<details><summary>$(ConvertTo-HtmlText $k)</summary><pre>$(ConvertTo-HtmlText $json)</pre></details>")
}
$al = Get-Content -LiteralPath $script:ActionLog -Raw -ErrorAction SilentlyContinue
[void]$sb.Append("<h2>Nhật ký thao tác của script</h2><pre>$(ConvertTo-HtmlText $al)</pre><p class='muted'>Script chỉ đọc. File tạo ra: thư mục kết quả này. Defender scan: $DefenderScan$(if ($DefenderScan -eq 'Custom') { ' (-DisableRemediation)' }).</p></div></body></html>")
$reportPath = Join-Path $OutDir 'report.html'
[IO.File]::WriteAllText($reportPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
Write-ActionLog ("DONE findings={0} (Khẩn {1}, Cao {2}, TB {3}, Thấp {4}) dấu hiệu={5} chưa kiểm={6}" -f $sorted.Count, $cnt.Critical, $cnt.High, $cnt.Medium, $cnt.Low, $ind.Count, $script:Unchecked.Count)
Write-Host "REPORT: $reportPath"
Write-Host "OUTDIR: $OutDir"
