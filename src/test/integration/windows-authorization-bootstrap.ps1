# Exercise the real system script host and JVM without requesting UAC or changing a target.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$work = [IO.Directory]::CreateTempSubdirectory('forge authorized bootstrap ').FullName
$variables = @('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','CLASSPATH','FORGE_CALLER_ENV')
$saved = @{}
try {
    $classes = [IO.Directory]::CreateDirectory((Join-Path $work 'classes')).FullName
    [IO.Directory]::CreateDirectory((Join-Path $work 'temp')) | Out-Null
    $source = Join-Path $PSScriptRoot 'authorization/AttachmentBrokerProbe.java'
    & "$env:JAVA_HOME/bin/javac.exe" --release 25 -d $classes $source
    if ($LASTEXITCODE -ne 0) { throw 'Could not compile the broker probe' }
    & "$env:JAVA_HOME/bin/jar.exe" --create --file (Join-Path $work 'GhidraDwarfForge.jar') -C $classes .
    if ($LASTEXITCODE -ne 0) { throw 'Could not package the broker probe' }
    & "$env:JAVA_HOME/bin/jlink.exe" --add-modules java.base --output (Join-Path $work 'jdk')
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the test runtime' }
    $broker = Join-Path $work 'attach.js'
    [IO.File]::Copy((Join-Path $PSScriptRoot '../../../support/forge-authorized-attach.js'), $broker)
    foreach ($name in $variables) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, '-XX:ForgeInvalidTestOption')
    }
    $request = 'C:\analyst files\request 雪 😀 $(literal).json'
    $control = 'C:\analyst files\cancel λ & literal'
    $request64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($request))
    $control64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($control))
    $cscript = [IO.Path]::Combine([Environment]::SystemDirectory, 'cscript.exe')
    & $cscript //Nologo //E:JScript $broker $request64 ('a' * 64) recover $control64
    if ($LASTEXITCODE -ne 17) { throw "Wrong protected JVM exit: $LASTEXITCODE" }
    $seen = [IO.File]::ReadAllLines((Join-Path $work 'observed.txt'))
    if ($seen.Count -ne 2 -or $seen[0] -cne $request -or $seen[1] -cne $control) { throw 'Wrong selected paths' }
    if (@(Get-ChildItem -Force -LiteralPath (Join-Path $work 'temp')).Count) { throw 'Temporary JVM directory retained' }
    & $cscript //Nologo //E:JScript $broker $request64 ('a' * 64) unsupported $control64
    if ($LASTEXITCODE -ne 70) { throw 'Unexpected operation was admitted' }
    Write-Output 'windows-authorization-bootstrap=PASS clean-JVM=true cwd=true unicode=true cancellation=true exit=17'
}
finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -LiteralPath $work -Recurse -Force
}
exit 0
