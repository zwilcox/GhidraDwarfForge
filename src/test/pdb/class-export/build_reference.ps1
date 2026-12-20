[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'class_export.cpp'
$directory = New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop
Push-Location -LiteralPath $directory.FullName
try {
    # Compile and link in a Visual Studio native-tools environment so real CRT type information is available.
    & cl.exe /nologo /c /GR /Od /Ob0 /GS- /Z7 /MD /W4 /WX /Foclasses.obj $source
    if ($LASTEXITCODE -ne 0) { throw 'MSVC failed to compile the RTTI fixture' }
    & link.exe /nologo /debug:full /incremental:no /opt:noref /opt:noicf /entry:fixture_entry /subsystem:console `
        /out:classes.exe /pdb:compiler.pdb /pdbaltpath:classes.pdb /map:classes.map classes.obj ucrt.lib vcruntime.lib
    if ($LASTEXITCODE -ne 0) { throw 'MSVC failed to link the RTTI fixture' }
    & .\classes.exe
    if ($LASTEXITCODE -ne 0) { throw 'Virtual calls or member values differ in the original executable' }
    $layoutSource = Join-Path $PSScriptRoot 'measure_layout.cpp'
    & cl.exe /nologo /GR /Od /Ob0 /GS- /MD /W4 /WX /Femeasure_layout.exe $layoutSource
    if ($LASTEXITCODE -ne 0) { throw 'MSVC failed to build the class layout probe' }
    $layout = @(& .\measure_layout.exe)
    if ($LASTEXITCODE -ne 0 -or @($layout -like 'type *').Count -ne 12 -or @($layout -like 'field *').Count -ne 14) {
        throw 'The class layout probe omitted a class or field'
    }
    $layout | Set-Content -Encoding ascii 'curated-fields.txt'
    $image = [System.IO.File]::ReadAllBytes((Join-Path $directory.FullName 'classes.exe'))
    $pe = [BitConverter]::ToInt32($image, 0x3c)
    $machine = [BitConverter]::ToUInt16($image, $pe + 4)
    $expected = @{ x64 = 0x8664; arm64 = 0xaa64 }[$env:VSCMD_ARG_TGT_ARCH]
    if (!$expected -or $machine -ne $expected) { throw "Unexpected compiler target machine $machine" }
    [ordered]@{
        compilerVersion = (Get-Item (Get-Command cl.exe).Source).VersionInfo.FileVersion
        target = $env:VSCMD_ARG_TGT_ARCH
        machine = $machine
        sourceSha256 = (Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant()
        fieldProbeSha256 = (Get-FileHash $layoutSource -Algorithm SHA256).Hash.ToLowerInvariant()
        fieldsSha256 = (Get-FileHash 'curated-fields.txt' -Algorithm SHA256).Hash.ToLowerInvariant()
        imageSha256 = (Get-FileHash 'classes.exe' -Algorithm SHA256).Hash.ToLowerInvariant()
        pdbSha256 = (Get-FileHash 'compiler.pdb' -Algorithm SHA256).Hash.ToLowerInvariant()
        mapSha256 = (Get-FileHash 'classes.map' -Algorithm SHA256).Hash.ToLowerInvariant()
        exitCode = 0
    } | ConvertTo-Json | Set-Content -Encoding utf8 'reference.json'
}
finally {
    Pop-Location
}
