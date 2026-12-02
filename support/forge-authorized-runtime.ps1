# Validate the administrator's deployment before asking Windows to start its broker.
function Assert-ForgeRuntimeAcl([System.IO.FileSystemInfo]$Item, [bool]$Ancestor) {
    if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Authorized runtime contains a reparse point: $($Item.FullName)"
    }
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $acl = [IO.FileSystemAclExtensions]::GetAccessControl($Item)
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl -or $null -eq $raw.Owner -or $raw.Owner.Value -notin $trusted) {
        throw "Authorized runtime needs an administrator-owned object with a DACL: $($Item.FullName)"
    }
    # Ancestors may permit creation of unrelated siblings (e.g. at the drive root).
    # Deny rights which could replace or redirect an already-verified child.
    $unsafe = [long]0x500D0150  # GENERIC_WRITE/ALL, WRITE_OWNER/DAC, DELETE, WRITE_ATTRIBUTES/EA, DELETE_CHILD
    if (-not $Ancestor) { $unsafe = $unsafe -bor 6 } # WRITE_DATA / APPEND_DATA
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($Ancestor -and ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly)) { continue }
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) {
            throw "Unsupported authorized runtime ACL: $($Item.FullName)"
        }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and
                ($ace.AccessMask -band $unsafe) -ne 0 -and $ace.SecurityIdentifier.Value -notin $trusted) {
            throw "Authorized runtime grants write or replacement rights to $($ace.SecurityIdentifier): $($Item.FullName)"
        }
    }
}

function Get-ForgeAuthorizedRuntime {
    if (-not [Environment]::Is64BitProcess) { throw 'Authorized attachment requires 64-bit PowerShell' }
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if (-not [IO.Path]::IsPathFullyQualified($programFiles)) { throw 'Cannot resolve the machine Program Files directory' }
    $base = [IO.DirectoryInfo]::new([IO.Path]::Combine($programFiles, 'GhidraDwarfForge'))
    if (-not $base.Exists) { throw "Administrator must provision the authorized runtime at $($base.FullName)" }
    $drive = [IO.DriveInfo]::new($base.Root.FullName)
    if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ine 'NTFS') {
        throw 'Authorized attachment requires a local NTFS installation'
    }
    for ($parent = $base.Parent; $null -ne $parent; $parent = $parent.Parent) {
        Assert-ForgeRuntimeAcl $parent $true
    }
    $pending = [Collections.Generic.Stack[IO.FileSystemInfo]]::new()
    $pending.Push($base)
    $temp = [IO.Path]::Combine($base.FullName, 'temp')
    while ($pending.Count -gt 0) {
        $item = $pending.Pop()
        Assert-ForgeRuntimeAcl $item $false
        # Other active helpers have private transient files under the secured temp root.
        if ($item -is [IO.DirectoryInfo] -and $item.FullName -ine $temp) {
            foreach ($child in $item.EnumerateFileSystemInfos()) { $pending.Push($child) }
        }
    }
    foreach ($name in @('attach.js', 'jdk/bin/java.exe', 'GhidraDwarfForge.jar', 'jna.jar', 'gson.jar')) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($base.FullName, $name))) {
            throw "Missing administrator-installed runtime file: $name"
        }
    }
    if (-not [IO.Directory]::Exists($temp)) { throw "Missing administrator-provisioned temporary directory: $temp" }
    return $base.FullName
}
