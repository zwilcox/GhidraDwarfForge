$ErrorActionPreference = 'Stop'
# The hosted checkout can be ReFS. Attachment and recovery require fixed local
# NTFS, including the paths passed to the installed extension.
$drive = [IO.DriveInfo]::new($env:SystemDrive)
if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -cne 'NTFS') {
    throw "Windows validation needs fixed local NTFS. $($drive.Name) is $($drive.DriveType) $($drive.DriveFormat)."
}
$root = Join-Path $drive.RootDirectory.FullName ('forge-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
# Use drive-qualified forward slashes for PowerShell, Python and MSYS2.
$root = $root.Replace('\', '/')
"root=$root" >> $env:GITHUB_OUTPUT
"FORGE_WINDOWS_TEST_RESULTS=$root/$env:GITHUB_JOB" >> $env:GITHUB_ENV
Write-Output "Windows validation results on $($drive.DriveFormat): $root/$env:GITHUB_JOB"
