# Bộ cài OpenGuard Kids trên máy của trẻ. Chạy bằng PowerShell "Run as Administrator":
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -ChildUser BeAn
# Cần có sẵn trong cùng thư mục: OGKAgentService.exe (repo này) và OGKTray.exe (repo ogk-tray).
param(
    [Parameter(Mandatory = $true)][string]$ChildUser,
    [string]$ApiBase = "https://api.openguardkids.com/api/v1",
    [string]$InstallDir = "C:\Program Files\OGK"
)
$ErrorActionPreference = "Stop"

# 1. Tài khoản của trẻ không được là Administrator (đề F5)
$admins = (Get-LocalGroupMember -SID "S-1-5-32-544" | ForEach-Object { $_.Name.Split('\')[-1] })
if ($admins -contains $ChildUser) {
    Write-Warning "Tài khoản '$ChildUser' đang thuộc nhóm Administrators. Đề yêu cầu tài khoản của trẻ là tài khoản thường."
}

# 2. Chép chương trình
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force .\OGKAgentService.exe, .\OGKTray.exe $InstallDir

# 3. Cấu hình (không chứa bí mật) + ACL chỉ SYSTEM/Administrators ghi
$dataDir = "$env:ProgramData\OGK\Agent"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
@{ api_base = $ApiBase; child_windows_user = $ChildUser } | ConvertTo-Json | ForEach-Object { [System.IO.File]::WriteAllText("$dataDir\agent_config.json", $_) }  # không BOM
icacls $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

# 4. Cài Windows Service, tự khởi động, tự chạy lại khi lỗi (Service Recovery của SCM)
& "$InstallDir\OGKAgentService.exe" --startup auto install
sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
sc.exe failureflag OGKAgentService 1 | Out-Null
Start-Service OGKAgentService

# 5. Tray tự chạy khi bất kỳ ai đăng nhập (HKLM: trẻ không xóa được vì không có quyền quản trị)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /t REG_SZ /d "`"$InstallDir\OGKTray.exe`"" /f | Out-Null

Write-Host "Đã cài xong. Đăng nhập tài khoản '$ChildUser', mở biểu tượng OG ở khay hệ thống và nhập mã ghép từ Dashboard."