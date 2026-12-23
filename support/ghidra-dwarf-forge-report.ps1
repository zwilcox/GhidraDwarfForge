#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ReportFile,
    [string]$BeforeFile,
    [string]$Function,
    [switch]$Summary,
    [switch]$TerminalStatus,
    [string]$GhidraDirectory = $env:GHIDRA_INSTALL_DIR,
    [string]$ExtensionDirectory = (Split-Path -Parent $PSScriptRoot),
    [string]$JavaExecutable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([string]::IsNullOrWhiteSpace($GhidraDirectory)) { throw 'GhidraDirectory or GHIDRA_INSTALL_DIR is required' }
$ghidra = (Resolve-Path -LiteralPath $GhidraDirectory).Path
$extension = (Resolve-Path -LiteralPath $ExtensionDirectory).Path
. (Join-Path $PSScriptRoot 'forge-java-runtime.ps1')
$java = Get-ForgeJava $ghidra $JavaExecutable
$classpath = Get-ForgeClasspath $ghidra $extension
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = $java
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
$info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
foreach ($argument in @('-cp',$classpath,
        'ghidradwarfforge.output.CoverageReportTool','--report-utf8-base64',
        (Encode-PathArgument (Get-AbsoluteFilesystemPath $ReportFile)))) {
    $info.ArgumentList.Add($argument)
}
if ($PSBoundParameters.ContainsKey('BeforeFile')) {
    $info.ArgumentList.Add('--before-utf8-base64')
    $info.ArgumentList.Add((Encode-PathArgument (Get-AbsoluteFilesystemPath $BeforeFile)))
}
if ($PSBoundParameters.ContainsKey('Function')) { $info.ArgumentList.Add('--function'); $info.ArgumentList.Add($Function) }
if ($Summary) { $info.ArgumentList.Add('--summary') }
if ($TerminalStatus) { $info.ArgumentList.Add('--terminal-status') }
$child = [Diagnostics.Process]::new()
$child.StartInfo = $info
$started = $false
$consoleEncoding = [Console]::OutputEncoding
try {
    # A caller outside PowerShell reads the pipeline in this encoding. Keep the reader's UTF-8.
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    if (-not $child.Start()) { throw 'Could not start report reader' }
    $started = $true
    # Drain both pipes concurrently without retaining an entire large comparison.
    $stderr = $child.StandardError.BaseStream.CopyToAsync([Console]::OpenStandardError())
    while ($null -ne ($line = $child.StandardOutput.ReadLine())) { Write-Output $line }
    $child.WaitForExit()
    [void]$stderr.GetAwaiter().GetResult()
    exit $child.ExitCode
}
finally {
    if ($started -and -not $child.HasExited) { $child.Kill($true); $child.WaitForExit() }
    $child.Dispose()
    [Console]::OutputEncoding = $consoleEncoding
}
