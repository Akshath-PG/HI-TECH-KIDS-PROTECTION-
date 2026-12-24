# Removes everything setup.ps1 made, including C:\HiTech Kids and what is in it.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$programs = 'C:\Program Files\HiTech Kids'
$root = 'C:\HiTech Kids'
$office = 'C:\HTK Test Office'
if (-not (Test-Path $office)) { throw 'This PC was not set up with setup.ps1, so nothing was removed.' }
if (Test-Path "$programs\htk-guard.exe") {
    & "$programs\htk-guard.exe" uninstall
    if ($LASTEXITCODE -ne 0) { throw 'uninstall failed' }
}
Get-Process htk-tray -ErrorAction SilentlyContinue | Where-Object Path -like "$programs\*" | Stop-Process -Force

# Guard's own records can be read and deleted only by Windows itself.
$work = "Remove-Item -Recurse -Force '$root', 'HKLM:\SOFTWARE\HiTech Kids'"
$task = 'HTK test removal'
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command `"$work`""
Register-ScheduledTask $task -Action $action -User 'S-1-5-18' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask $task
for ($i = 0; $i -lt 60 -and ((Test-Path $root) -or (Test-Path 'HKLM:\SOFTWARE\HiTech Kids')); $i++) {
    Start-Sleep -Milliseconds 500
}
Unregister-ScheduledTask $task -Confirm:$false

Get-LocalUser 'HTK Student' -ErrorAction SilentlyContinue | Remove-LocalUser
Remove-Item 'C:\Users\Public\Desktop\HTK open.cmd', 'C:\Users\Public\Desktop\HTK save.cmd' -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $programs -ErrorAction SilentlyContinue
$left = @($root, $programs, 'HKLM:\SOFTWARE\HiTech Kids') | Where-Object { Test-Path $_ }
if ($left) { throw "Could not remove: $($left -join ', '). Restart the PC and run this again." }
Remove-Item -Recurse -Force $office
Write-Host 'Everything is removed.'
