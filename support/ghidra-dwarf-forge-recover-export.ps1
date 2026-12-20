#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Inventory,
    [Parameter(Mandatory)][string[]]$OutputPath,
    [switch]$Apply,
    [switch]$LegacyWriterStopped,
    [string]$GhidraDirectory = $env:GHIDRA_INSTALL_DIR,
    [string]$ExtensionDirectory = (Split-Path -Parent $PSScriptRoot),
    [string]$JavaExecutable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([string]::IsNullOrWhiteSpace($GhidraDirectory)) { throw 'GhidraDirectory or GHIDRA_INSTALL_DIR is required' }
. (Join-Path $PSScriptRoot 'forge-java-runtime.ps1')
$ghidra = (Resolve-Path -LiteralPath $GhidraDirectory).Path
$extension = (Resolve-Path -LiteralPath $ExtensionDirectory).Path
$java = Get-ForgeJava $ghidra $JavaExecutable
$classpath = Get-ForgeClasspath $ghidra $extension
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$arguments = @('-cp', $classpath, 'ghidradwarfforge.output.PublicationRecovery',
    '--inventory-utf8-base64', [Convert]::ToBase64String($utf8.GetBytes($Inventory)))
foreach ($path in $OutputPath) {
    $arguments += @('--output-utf8-base64', [Convert]::ToBase64String($utf8.GetBytes($path)))
}
if ($Apply) { $arguments += '--apply' }
if ($LegacyWriterStopped) { $arguments += '--legacy-writer-stopped' }
& $java @arguments
exit $LASTEXITCODE
