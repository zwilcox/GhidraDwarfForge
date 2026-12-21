# Shared by the installed PowerShell launchers.
function Get-AbsoluteFilesystemPath([string] $Path) {
    $provider = $null
    $drive = $null
    # Set-Location does not update Environment.CurrentDirectory. Resolve with
    # PowerShell's filesystem provider, just as Tee-Object resolves its path.
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $Path, [ref] $provider, [ref] $drive)
    if ($provider.Name -ne 'FileSystem') {
        throw "path must use the filesystem provider: $Path"
    }
    return $full
}

function Get-ForgeJava([string]$Ghidra, [string]$Executable) {
    if ([string]::IsNullOrWhiteSpace($Executable)) {
        $name = if ($IsWindows) { 'java.exe' } else { 'java' }
        $bootstrap = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $bootstrap) { $path = $bootstrap.Source }
        elseif ($env:JAVA_HOME) { $path = Join-Path $env:JAVA_HOME "bin/$name" }
        else { throw 'Java is required to launch Ghidra' }
        $homePath = & $path -cp (Join-Path $Ghidra 'support/LaunchSupport.jar') LaunchSupport $Ghidra '-jdk_home'
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($homePath)) {
            throw 'Ghidra could not select a supported JDK'
        }
        $Executable = Join-Path $homePath "bin/$name"
    }
    $path = (Resolve-Path -LiteralPath $Executable).Path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or ($IsWindows -and [IO.Path]::GetExtension($path) -ine '.exe')) {
        throw 'Select a Java executable'
    }
    return $path
}

function Get-ForgeRuntimeJar([string]$Directory, [string]$Name) {
    $pattern = '^' + [regex]::Escape($Name) + '-[0-9]+(?:\.[0-9]+)*\.jar$'
    $jars = @(Get-ChildItem -LiteralPath $Directory -File -ErrorAction Stop |
        Where-Object { $_.Name -cmatch $pattern })
    if ($jars.Count -eq 0) { throw "Missing installed $Name runtime JAR in $Directory" }
    if ($jars.Count -gt 1) { throw "Multiple installed $Name runtime JARs in $Directory" }
    return $jars[0].FullName
}

function Get-ForgeClasspath([string]$Ghidra, [string]$Extension) {
    $dependencies = @(
        (Join-Path $Extension 'lib/GhidraDwarfForge.jar'),
        (Get-ForgeRuntimeJar (Join-Path $Ghidra 'Ghidra/Framework/Pty/lib') 'jna'),
        (Get-ForgeRuntimeJar (Join-Path $Ghidra 'Ghidra/Framework/Generic/lib') 'gson')
    )
    foreach ($dependency in $dependencies) {
        if (-not (Test-Path -LiteralPath $dependency -PathType Leaf)) { throw "Missing installed dependency: $dependency" }
        if ($dependency.Contains([IO.Path]::PathSeparator)) { throw 'Installation path contains the Java classpath separator' }
    }
    return ($dependencies -join [IO.Path]::PathSeparator)
}

function Encode-PathArgument([string]$Value, [int]$MaximumCharacters = 16384) {
    if ($Value.Length -eq 0 -or $Value.Length -gt $MaximumCharacters -or $Value.Contains([char]0)) {
        throw 'Path argument must be nonempty, bounded and contain no NUL'
    }
    # Use ASCII transport so the Windows launcher can pass paths outside
    # the active ANSI code page to Java without losing characters.
    return [Convert]::ToBase64String([Text.UTF8Encoding]::new($false, $true).GetBytes($Value))
}
