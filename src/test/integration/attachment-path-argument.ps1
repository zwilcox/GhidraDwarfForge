#Requires -Version 7.0
# Exercise the production encoder without starting Java or requesting authorization.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../../support/forge-java-runtime.ps1')
$checks = 0
foreach ($literal in @('/tmp/λ 空 😀.json', 'C:\path with spaces\λ [literal] $() ` ;.json', ('空' * 16384))) {
    $encoded = Encode-PathArgument $literal
    if ($encoded -cnotmatch '^[A-Za-z0-9+/]*={0,2}$') { throw 'Transport is not ASCII Base64' }
    $decoded = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($encoded))
    if ($decoded -cne $literal) { throw 'Literal path changed during transport' }
    $checks++
}
if ((Encode-PathArgument '/tmp/λ 空 😀.json') -cne 'L3RtcC/OuyDnqbog8J+YgC5qc29u') { throw 'Java/PowerShell fixed vector mismatch' }
$checks++
foreach ($invalid in @('', ('bad' + [char]0 + 'path'), ('a' * 16385), [string][char]0xD800)) {
    $rejected = $false
    try { Encode-PathArgument $invalid | Out-Null }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid literal path accepted' }
    $checks++
}
Write-Output "attachment-path-argument=PASS checks=$checks native-windows-launch=false"
