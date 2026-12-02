#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$RequestFile,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$RequestSha256,
    [string]$GhidraDirectory = $env:GHIDRA_INSTALL_DIR,
    [string]$ExtensionDirectory = (Split-Path -Parent $PSScriptRoot),
    [string]$JavaExecutable,
    [string]$CancellationFile,
    [switch]$Recover,
    [switch]$Preview,
    [switch]$ConfirmTargetChange,
    [switch]$Authorize
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'This launcher requires Windows and PowerShell 7 or later' }
if (-not [IO.Path]::IsPathFullyQualified($RequestFile)) { throw 'RequestFile must be absolute' }
if ([string]::IsNullOrWhiteSpace($GhidraDirectory)) { throw 'GhidraDirectory or GHIDRA_INSTALL_DIR is required' }
$ghidra = (Resolve-Path -LiteralPath $GhidraDirectory).Path
$extension = (Resolve-Path -LiteralPath $ExtensionDirectory).Path
. (Join-Path $PSScriptRoot 'forge-java-runtime.ps1')
$java = Get-ForgeJava $ghidra $JavaExecutable
$classpath = Get-ForgeClasspath $ghidra $extension
$arguments = [Collections.Generic.List[string]]::new()
function Encode-PathArgument([string]$Value) {
    if ($Value.Length -eq 0 -or $Value.Length -gt 16384 -or $Value.Contains([char]0)) {
        throw 'Path argument must be nonempty, bounded and contain no NUL'
    }
    # Use ASCII transport so the Windows launcher can pass paths outside
    # the active ANSI code page to Java without losing characters.
    return [Convert]::ToBase64String([Text.UTF8Encoding]::new($false, $true).GetBytes($Value))
}
$encodedRequest = Encode-PathArgument $RequestFile
$encodedCancellation = '-'
foreach ($argument in @('--enable-native-access=ALL-UNNAMED','-cp',$classpath,
        'ghidradwarfforge.output.AttachmentHelper','--request-utf8-base64',$encodedRequest,'--request-sha256',$RequestSha256)) {
    $arguments.Add($argument)
}
if ($Recover) { $arguments.Add('--recover') }
if (-not [string]::IsNullOrWhiteSpace($CancellationFile)) {
    if (-not [IO.Path]::IsPathFullyQualified($CancellationFile)) { throw 'CancellationFile must be absolute' }
    $arguments.Add('--cancel-file-utf8-base64')
    $encodedCancellation = Encode-PathArgument $CancellationFile
    $arguments.Add($encodedCancellation)
}

# ArgumentList performs Windows argument quoting. No cmd.exe, -Command,
# Invoke-Expression, interpolated script or temporary command file is used.
function New-StartInfo([bool]$Elevated, [bool]$ReadOnly) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $java
    $info.UseShellExecute = $Elevated
    if ($Elevated) {
        . (Join-Path $PSScriptRoot 'forge-authorized-runtime.ps1')
        $base = Get-ForgeAuthorizedRuntime
        $info.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'cscript.exe')
        $info.WorkingDirectory = $base
        $info.Verb = 'runas'
        $operation = if ($Recover) { 'recover' } else { 'attach' }
        foreach ($argument in @('//Nologo', '//E:JScript', [IO.Path]::Combine($base, 'attach.js'),
                $encodedRequest, $RequestSha256, $operation, $encodedCancellation)) {
            $info.ArgumentList.Add($argument)
        }
        return $info
    }
    foreach ($argument in $arguments) { $info.ArgumentList.Add($argument) }
    if ($ReadOnly) {
        $info.ArgumentList.Add('--preview')
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
        $info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    }
    else {
        $info.ArgumentList.Add('--confirm-target-change')
        $info.ArgumentList.Add('--enable-security-privilege')
    }
    return $info
}

$review = [Diagnostics.Process]::new()
$review.StartInfo = New-StartInfo $false $true
try {
    if (-not $review.Start()) { throw 'Could not start read-only selection preview' }
    $stdout = $review.StandardOutput.ReadToEndAsync()
    $stderr = $review.StandardError.ReadToEndAsync()
    if (-not $review.WaitForExit(60000)) {
        $review.Kill($true)
        $review.WaitForExit()
        throw 'Read-only preview timed out; attachment was not started'
    }
    [Console]::Out.Write($stdout.GetAwaiter().GetResult())
    [Console]::Error.Write($stderr.GetAwaiter().GetResult())
    if ($review.ExitCode -ne 0) { exit $review.ExitCode }
}
finally { $review.Dispose() }
if ($Preview) { exit 0 }
if (-not $ConfirmTargetChange) {
    [Console]::Error.WriteLine('Review the selection and pass -ConfirmTargetChange to modify the executable.')
    exit 64
}
[Console]::Error.WriteLine('Starting explicit target change. The separate helper enables only its existing SeSecurityPrivilege and restores its original state. Preserve the selected recovery request, backups and receipts.')
$child = [Diagnostics.Process]::new()
$child.StartInfo = New-StartInfo $Authorize.IsPresent $false
try {
    # UAC is requested only by -Authorize. Decline or permission failure is final;
    # never silently retry a non-elevated operation with a different token.
    if (-not $child.Start()) { throw 'Could not start attachment helper' }
    $child.WaitForExit()
    $status = $child.ExitCode
    if ($Authorize) {
        # ShellExecute/UAC cannot redirect the elevated console. Durable
        # transaction receipts remain authoritative if that console is closed.
        [Console]::Out.WriteLine((@{ launcherExitCode=$status; receiptIsAuthoritative=$true } | ConvertTo-Json -Compress))
    }
    exit $status
}
finally { $child.Dispose() }
