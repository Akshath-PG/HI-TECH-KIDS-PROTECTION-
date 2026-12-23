# Sets up a test copy of HiTech Kids Guard on this PC, with a throwaway key.
# Run in PowerShell as administrator. remove.ps1 takes everything away again.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$programs = 'C:\Program Files\HiTech Kids'
$root = 'C:\HiTech Kids'
$office = 'C:\HTK Test Office'
$student = 'HTK Student'
foreach ($p in $programs, $root, $office, 'HKLM:\SOFTWARE\HiTech Kids') {
    if (Test-Path $p) { throw "$p already exists. Run remove.ps1 first." }
}

function Invoke-Tool([string]$exe) {
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path $exe -Leaf) $($args[0]) failed" }
}

# A small HiTech Kids office. Only administrators can read it.
New-Item -ItemType Directory $office | Out-Null
icacls $office /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
$env:HTK_OFFICE_HOME = "$office\home"
$env:HTK_OFFICE_PASSPHRASE = [guid]::NewGuid().ToString()
Set-Content "$office\passphrase.txt" $env:HTK_OFFICE_PASSPHRASE
Copy-Item "$PSScriptRoot\htk-office.exe" $office
$tool = "$office\htk-office.exe"
$text = (Invoke-Tool $tool init-master) -join "`n"
if ($text -notmatch 'HTK_MASTER_PUBKEY=([0-9a-f]{64})') { throw 'no public key' }
$key = $Matches[1]
New-Item -ItemType Directory "$office\templates\WordCraft" | Out-Null
Set-Content "$office\templates\WordCraft\Letter.txt" 'Dear friend, this is the test letter.'
Invoke-Tool $tool pack create --name TEST --src "$office\templates" --out "$office\pack"
Invoke-Tool $tool school add --id TEST --name 'Test School'

# The programs.
New-Item -ItemType Directory $programs | Out-Null
Copy-Item "$PSScriptRoot\htk-guard.exe", "$PSScriptRoot\htk-tray.exe", "$PSScriptRoot\wordcraft.exe" $programs
Invoke-Tool $tool programs --program "wordcraft=$programs\wordcraft.exe" --out "$programs\programs.htkm"
New-Item 'HKLM:\SOFTWARE\HiTech Kids\Guard' -Force | Out-Null
New-ItemProperty 'HKLM:\SOFTWARE\HiTech Kids\Guard' TestMasterKey -Value $key | Out-Null
$guard = "$programs\htk-guard.exe"
Invoke-Tool $guard install --school TEST --pc PC-01
'2468', '2468' | & $guard set-pin
if ($LASTEXITCODE -ne 0) { throw 'set-pin failed' }

# Activation. The licence ends in 20 days, so the renewal reminder shows.
New-Item -ItemType Directory "$office\requests" | Out-Null
Invoke-Tool $guard request --out "$office\requests\request.htkr"
$until = (Get-Date).ToUniversalTime().AddDays(20).ToString('yyyy-MM-dd')
Invoke-Tool $tool licence issue --school TEST --requests "$office\requests" --packs TEST --until $until --out "$office\licence.htkl"
Invoke-Tool $guard import "$office\licence.htkl"
Copy-Item "$office\pack\WordCraft\*" "$root\Sample Template Files\WordCraft"

# A student account, and two files on every desktop that stand in for WordCraft.
$password = 'Htk-' + (Get-Random -Minimum 100000 -Maximum 999999)
New-LocalUser $student -Password (ConvertTo-SecureString $password -AsPlainText -Force) | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member $student
$desktop = 'C:\Users\Public\Desktop'
Set-Content "$desktop\HTK open.cmd" @"
@echo Template:
@"$programs\wordcraft.exe" open "$root\Sample Template Files\WordCraft\Letter.txt.htk"
@echo Saved work:
@"$programs\wordcraft.exe" open "$root\Saved Files\WordCraft\My work.txt.htk"
@pause
"@
Set-Content "$desktop\HTK save.cmd" @"
@set /p t=Type a line to save: 
@"$programs\wordcraft.exe" save "WordCraft/My work.txt.htk" "%t%" && echo Saved
@pause
"@
Write-Host ''
Write-Host "Ready. Teacher PIN: 2468. Student account: $student, password: $password"
