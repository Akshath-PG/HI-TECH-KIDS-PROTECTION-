# Prints a code from the test office: code.ps1 renew, usb, clock or pin.
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidateSet('renew', 'usb', 'clock', 'pin')][string]$Kind)
$ErrorActionPreference = 'Stop'
$office = 'C:\HTK Test Office'
$env:HTK_OFFICE_HOME = "$office\home"
$env:HTK_OFFICE_PASSPHRASE = Get-Content "$office\passphrase.txt"
$pc = '--school', 'TEST', '--pc', 'PC-01'
$command = switch ($Kind) {
    'renew' { 'renew', '--school', 'TEST', '--months', '11' }
    'usb' { @('usb-unlock') + $pc + '--minutes', '5' }
    'clock' { @('unlock') + $pc + '--reason', 'clock' }
    'pin' { @('pin-reset') + $pc }
}
& "$office\htk-office.exe" @command
exit $LASTEXITCODE
