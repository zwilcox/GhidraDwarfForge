param(
    [Parameter(Mandatory)][string]$Results,
    [string]$Jna
)
$ErrorActionPreference = 'Stop'
$classes = New-Item -ItemType Directory -Force (Join-Path $Results 'classes')
if (-not $Jna) {
    $Jna = Join-Path $Results 'jna-5.14.0.jar'
    Invoke-WebRequest 'https://repo.maven.apache.org/maven2/net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar' -OutFile $Jna
}
if ((Get-FileHash $Jna -Algorithm SHA256).Hash.ToLowerInvariant() -ne '34ed1e1f27fa896bca50dbc4e99cf3732967cec387a7a0d5e3486c09673fe8c6') {
    throw 'Test dependency differs from Ghidra JNA'
}
$jar = Join-Path $Results 'supervisor.jar'
$sources = (Get-ChildItem src/main/java/ghidradwarfforge/supervisor/*.java).FullName
& javac --release 25 -cp $Jna -d $classes.FullName @sources src/main/java/ghidradwarfforge/output/FileDigests.java src/main/java/ghidradwarfforge/output/FileSystemPaths.java
if ($LASTEXITCODE -ne 0) { throw 'Java supervisor compilation failed' }
& jar --create --file $jar -C $classes.FullName .
if ($LASTEXITCODE -ne 0) { throw 'Java supervisor packaging failed' }
python src/test/integration/validator-supervisor.py --helper $jar --jna $Jna `
    --java (Get-Command java).Source --supervisor-only --results (Join-Path $Results 'runtime')
if ($LASTEXITCODE -ne 0) { throw 'Java supervisor behavior checks failed' }
& javac --release 25 -cp "$jar;$Jna" -d $classes.FullName src/test/java/ghidradwarfforge/supervisor/WindowsValidatorPipeSmoke.java
if ($LASTEXITCODE -ne 0) { throw 'Windows pipe test compilation failed' }
& java --enable-native-access=ALL-UNNAMED -cp "$($classes.FullName);$Jna" ghidradwarfforge.supervisor.WindowsValidatorPipeSmoke (Get-Command python).Source (Join-Path $Results 'pipe')
if ($LASTEXITCODE -ne 0) { throw 'Windows pipe EOF and I/O regression failed' }
