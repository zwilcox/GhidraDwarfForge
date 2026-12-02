# Shared by the installed PowerShell launchers.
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

function Get-ForgeClasspath([string]$Ghidra, [string]$Extension) {
    $dependencies = @(
        (Join-Path $Extension 'lib/GhidraDwarfForge.jar'),
        (Join-Path $Ghidra 'Ghidra/Framework/Pty/lib/jna-5.14.0.jar'),
        (Join-Path $Ghidra 'Ghidra/Framework/Generic/lib/gson-2.13.2.jar')
    )
    foreach ($dependency in $dependencies) {
        if (-not (Test-Path -LiteralPath $dependency -PathType Leaf)) { throw "Missing installed dependency: $dependency" }
        if ($dependency.Contains([IO.Path]::PathSeparator)) { throw 'Installation path contains the Java classpath separator' }
    }
    return ($dependencies -join [IO.Path]::PathSeparator)
}
