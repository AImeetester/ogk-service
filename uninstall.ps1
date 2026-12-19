# Gỡ OpenGuard Kids (Run as Administrator). Dừng Service sẽ tự trả DNS của card mạng về như cũ.
param([string]$InstallDir = "C:\Program Files\OGK")
Stop-Service OGKAgentService -ErrorAction SilentlyContinue
& "$InstallDir\OGKAgentService.exe" remove
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /f 2>$null
Get-Process OGKTray -ErrorAction SilentlyContinue | Stop-Process -Force
# Phòng khi Service bị tắt đột ngột: đưa DNS về DHCP
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }
ipconfig /flushdns | Out-Null
Remove-Item -Recurse -Force "$env:ProgramData\OGK" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
Write-Host "Đã gỡ OpenGuard Kids."