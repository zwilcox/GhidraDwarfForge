# Disposable Windows Actions runner only. Provision the independently protected
# runtime before the normal GUI uses its production UAC path.
function Invoke-ForgeAuthorizedGui([string]$Module, [string]$Ghidra, [scriptblock]$Journey) {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($env:GITHUB_ACTIONS -ne 'true' -or -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The Windows authorization fixture requires a disposable administrator runner'
    }
    $base = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles), 'GhidraDwarfForge')
    # Refuse a pre-existing directory. Only clean the installation created here.
    $directory = New-Item -ItemType Directory -Path $base -ErrorAction Stop
    try {
        $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($admins)
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @($admins, $system, $users)) {
            $rights = if ($sid -eq $users) { 'ReadAndExecute' } else { 'FullControl' }
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $rights,
                'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]$directory, $acl)
        foreach ($pair in @(
                @("$Module/support/forge-authorized-attach.js", 'attach.js'),
                @("$Module/lib/GhidraDwarfForge.jar", 'GhidraDwarfForge.jar'),
                @("$Ghidra/Ghidra/Framework/Pty/lib/jna-5.14.0.jar", 'jna.jar'),
                @("$Ghidra/Ghidra/Framework/Generic/lib/gson-2.13.2.jar", 'gson.jar'))) {
            [IO.File]::Copy($pair[0], [IO.Path]::Combine($base, $pair[1]))
        }
        $jdk = Join-Path $base 'jdk'
        & "$env:JAVA_HOME/bin/jlink.exe" --add-modules java.se,jdk.unsupported,jdk.zipfs --output $jdk
        if ($LASTEXITCODE -ne 0) { throw 'Could not produce the protected Java runtime' }
        # Some JDK images deduplicate their licenses with symbolic links.
        foreach ($file in (Get-ChildItem -LiteralPath $jdk -Recurse -File -Attributes ReparsePoint)) {
            $target = $file.ResolveLinkTarget($true)
            if (-not $target.FullName.StartsWith("$jdk\", [StringComparison]::OrdinalIgnoreCase)) {
                throw "External JDK image link: $file"
            }
            $bytes = [IO.File]::ReadAllBytes($target.FullName)
            [IO.File]::Delete($file.FullName)
            [IO.File]::WriteAllBytes($file.FullName, $bytes)
        }
        $temp = [IO.Directory]::CreateDirectory((Join-Path $base 'temp'))
        $private = [Security.AccessControl.DirectorySecurity]::new()
        $private.SetOwner($admins)
        $private.SetAccessRuleProtection($true, $false)
        foreach ($sid in @($admins, $system)) {
            $private.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl',
                'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        $private.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'ReadPermissions,ReadAttributes', 'Allow'))
        [IO.FileSystemAclExtensions]::SetAccessControl($temp, $private)
        $validators = [IO.Directory]::CreateDirectory((Join-Path $base 'validators')).FullName
        [IO.File]::Copy($env:FORGE_GUI_CANCEL_VALIDATOR, (Join-Path $validators 'readelf.exe'))
        [IO.File]::Copy($env:FORGE_GUI_LLVM, (Join-Path $validators 'llvm.exe'))
        [IO.File]::Copy($env:FORGE_GUI_STRICT, (Join-Path $validators 'strict.exe'))
        & ([IO.Path]::Combine([Environment]::SystemDirectory, 'icacls.exe')) $base /setowner '*S-1-5-32-544' /T /Q
        if ($LASTEXITCODE -ne 0) { throw 'Could not set the protected installation owner' }

        . (Join-Path $Module 'support/forge-authorized-runtime.ps1')
        if ((Get-ForgeAuthorizedRuntime) -ine $base) { throw 'Secure installation was not admitted' }
        $probe = [IO.FileInfo]::new((Join-Path $base 'acl-control.txt'))
        [IO.File]::WriteAllText($probe.FullName, 'inert ACL fixture')
        $bad = [IO.FileSystemAclExtensions]::GetAccessControl($probe)
        $bad.SetOwner($admins)
        $bad.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'WriteData', 'Allow'))
        [IO.FileSystemAclExtensions]::SetAccessControl($probe, $bad)
        $reason = ''
        try { Get-ForgeAuthorizedRuntime | Out-Null } catch { $reason = $_.Exception.Message }
        if ($reason -notlike '*grants write or replacement*acl-control.txt*') { throw "Writable fixture admission: $reason" }
        $probe.Delete()

        $classpath = @('GhidraDwarfForge.jar','jna.jar','gson.jar') | ForEach-Object { Join-Path $base $_ }
        & python (Join-Path $PSScriptRoot 'authorized-attachment.py') (Join-Path $jdk 'bin/java.exe') --disable-@files --enable-native-access=ALL-UNNAMED '-Dghidradwarfforge.authorizedAttachment=true' -cp ($classpath -join ';') ghidradwarfforge.output.AttachmentHelper
        if ($LASTEXITCODE -ne 0) { throw 'Expected the protected Java helper to report the exact validator mismatch' }
        $previous = $env:JAVA_TOOL_OPTIONS
        try {
            $env:JAVA_TOOL_OPTIONS = '-XX:ForgeInvalidTestOption'
            $hostBinary = [IO.Path]::Combine([Environment]::SystemDirectory, 'cscript.exe')
            & python (Join-Path $PSScriptRoot 'authorized-attachment.py') --windows-broker $hostBinary (Join-Path $base 'attach.js')
            if ($LASTEXITCODE -ne 0) { throw 'Protected Windows broker mismatch control failed' }
        }
        finally { $env:JAVA_TOOL_OPTIONS = $previous }
        $env:FORGE_GUI_CANCEL_MARKER = Join-Path $validators 'readelf.exe.started'
        & $Journey
    }
    finally {
        Remove-Item Env:\FORGE_GUI_CANCEL_MARKER -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $directory.FullName -Recurse -Force -ErrorAction Stop
    }
}
