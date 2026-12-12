# Install the Windows SDK debugger component on hosted images which omit it.
param(
    [Parameter(Mandatory)] [ValidateSet('x86', 'x64', 'arm64')] [string] $Architecture
)
$ErrorActionPreference = 'Stop'

function Find-Debugger {
    foreach ($programs in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($programs) {
            $candidate = Join-Path $programs "Windows Kits/10/Debuggers/$Architecture/cdb.exe"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
        }
    }
}

if (Find-Debugger) { return }
$installer = Join-Path $env:RUNNER_TEMP 'forge-winsdksetup.exe'
Invoke-WebRequest 'https://go.microsoft.com/fwlink/?linkid=2349110' -OutFile $installer
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation(?:,|$)') {
    throw 'Windows SDK installer signature verification failed'
}
$process = Start-Process -FilePath $installer -Wait -PassThru -ArgumentList @(
    '/features', 'OptionId.WindowsDesktopDebuggers', '/q', '/norestart', '/ceip', 'off')
if ($process.ExitCode -notin @(0, 3010) -or -not (Find-Debugger)) {
    throw "SDK installer returned $($process.ExitCode). The $Architecture debugger is required."
}
