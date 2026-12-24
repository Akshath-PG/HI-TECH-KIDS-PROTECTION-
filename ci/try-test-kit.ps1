# Puts the test kit together in ./kit and runs its scripts once, as a user would.
$ErrorActionPreference = 'Stop'
$bin = 'target\debug'
New-Item -ItemType Directory kit -Force | Out-Null
Copy-Item "$bin\htk-guard.exe", "$bin\htk-tray.exe", "$bin\htk-office.exe", 'test-kit\*.ps1', 'docs\guard-test-checklist.md' kit
Copy-Item "$bin\examples\demo_program.exe" kit\wordcraft.exe

./kit/setup.ps1
$programs = 'C:\Program Files\HiTech Kids'
function Test-Open($file, $text) {
    $out = & "$programs\wordcraft.exe" open $file
    if ($LASTEXITCODE -ne 0 -or $out -ne $text) { throw "opening ${file}: $out" }
}
Test-Open 'C:\HiTech Kids\Sample Template Files\WordCraft\Letter.txt.htk' 'Dear friend, this is the test letter.'
& "$programs\wordcraft.exe" save 'WordCraft/My work.txt.htk' 'hello'
Test-Open 'C:\HiTech Kids\Saved Files\WordCraft\My work.txt.htk' 'hello'
$status = & "$programs\htk-guard.exe" status | ConvertFrom-Json
if ($status.state -ne 'active' -or -not $status.teacher_notice -or -not $status.pin_set) { throw "$status" }
foreach ($kind in 'renew', 'usb') {
    $out = (./kit/code.ps1 $kind) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "code.ps1 $kind" }
    # The code is the last word that has dashes and only capitals and digits.
    $code = [regex]::Matches($out, '(?:[0-9A-Z]+-){3,}[0-9A-Z]+') | Select-Object -Last 1
    & "$programs\htk-guard.exe" code $code.Value
    if ($LASTEXITCODE -ne 0) { throw "code $kind did not work" }
}
$tray = Start-Process "$programs\htk-tray.exe" -PassThru
Start-Sleep 5
if ($tray.HasExited) { throw 'the tray app stopped' }
./kit/remove.ps1
