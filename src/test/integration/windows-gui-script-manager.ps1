param(
    [Parameter(Mandatory = $true)] [string] $GhidraDirectory,
    [Parameter(Mandatory = $true)] [string] $ModuleDirectory,
    [Parameter(Mandatory = $true)] [string] $Fixture,
    [Parameter(Mandatory = $true)] [string] $Reference,
    [string] $Results = (Join-Path $PSScriptRoot '..\..\..\build\test-results\windows-host')
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) {
    throw 'The Windows Script Manager journey requires native Windows execution.'
}
$ghidra = (Resolve-Path -LiteralPath $GhidraDirectory).ProviderPath
$module = (Resolve-Path -LiteralPath $ModuleDirectory).ProviderPath
$fixturePath = (Resolve-Path -LiteralPath $Fixture).ProviderPath
$referencePath = (Resolve-Path -LiteralPath $Reference).ProviderPath
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).ProviderPath
$strictChecker = if ($env:FORGE_GUI_CHECKER_BUNDLE) {
    (Resolve-Path -LiteralPath (Join-Path $env:FORGE_GUI_CHECKER_BUNDLE 'bin/forge-dwarf-check.exe')).ProviderPath
}
else {
    (Get-Command forge-dwarf-check.exe -CommandType Application -ErrorAction Stop).Source
}
foreach ($tool in @('java', 'javac', 'readelf.exe', 'llvm-dwarfdump.exe')) {
    Get-Command $tool -ErrorAction Stop | Out-Null
}
foreach ($script in @('GhidraDwarfForge.java', 'ExportGhidraDwarfForge.java')) {
    if (-not (Test-Path -LiteralPath (Join-Path $module "ghidra_scripts\$script") -PathType Leaf)) {
        throw "installed script is missing: $script"
    }
}
$manifest = @(Get-Content -LiteralPath (Join-Path $module 'RELEASE-SHA256SUMS'))
if ($manifest.Count -eq 0) { throw 'installed release checksum manifest is empty' }
foreach ($entry in $manifest) {
    if ($entry -notmatch '^([0-9a-f]{64})  (.+)$') {
        throw "invalid release checksum record: $entry"
    }
    $expected = $Matches[1]
    $file = Join-Path $module $Matches[2]
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
        throw "installed release checksum mismatch: $file"
    }
}
$root = Join-Path $Results 'gui-script-manager'
if ($env:GHIDRA_GUI_UNWIND -eq '1') {
    $root = Join-Path $Results 'gui-unwind'
}
$work = Join-Path $root ('run.' + [Guid]::NewGuid().ToString('N') + ' GUI paths')
foreach ($directory in @('', 'classes', 'settings', 'cache', 'tmp', 'user')) {
    New-Item -ItemType Directory -Force (Join-Path $work $directory) | Out-Null
}
Write-Output "windows-gui-script-manager-results=$work"
$before = (Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256).Hash

# Java argument files avoid Windows' command-line limit for the Ghidra classpath.
function Write-JavaArguments {
    param([string] $Path, [string[]] $Values)
    $quoted = foreach ($value in $Values) {
        '"' + $value.Replace('\', '\\').Replace('"', '\"') + '"'
    }
    [System.IO.File]::WriteAllLines($Path, [string[]] $quoted,
        [System.Text.UTF8Encoding]::new($false))
}

function Invoke-Validator {
    param([string] $Command, [string[]] $Arguments, [string] $Name)
    $stdout = Join-Path $work "$Name.txt"
    $stderr = Join-Path $work "$Name.stderr"
    & $Command @Arguments 1> $stdout 2> $stderr
    if ($LASTEXITCODE -ne 0) {
        throw "$Command failed with exit code $LASTEXITCODE; see $stdout and $stderr"
    }
    if ((Get-Item -LiteralPath $stderr).Length -ne 0 -or
            (Get-Content -LiteralPath $stdout -Raw) -match '(?im)^\s*(warning|error):') {
        throw "$Command reported diagnostics; see $stdout and $stderr"
    }
}

$jars = @(Join-Path $module 'lib\GhidraDwarfForge.jar')
$jars += Get-ChildItem -LiteralPath (Join-Path $ghidra 'Ghidra') -Recurse -File -Filter '*.jar' |
    Where-Object { $_.FullName -notmatch '[/\\](Extensions|data)[/\\]' } |
    Sort-Object FullName | ForEach-Object FullName
$classpath = $jars -join [System.IO.Path]::PathSeparator
$classes = Join-Path $work 'classes'
$gui = Join-Path $PSScriptRoot 'gui'
$compileArgs = Join-Path $work 'javac.args'
Write-JavaArguments $compileArgs @('--release', '25', '-cp', $classpath, '-d', $classes,
    (Join-Path $gui 'GuiTestSupport.java'), (Join-Path $gui 'GuiTableClickSmoke.java'),
    (Join-Path $gui 'GuiFileChooserSmoke.java'),
    (Join-Path $gui 'GuiTaskCancellation.java'),
    (Join-Path $gui 'GuiScriptManagerSmoke.java'))
& javac "@$compileArgs" 2>&1 | Tee-Object -LiteralPath (Join-Path $work 'compile.log')
if ($LASTEXITCODE -ne 0) { throw "GUI driver compilation failed: $LASTEXITCODE" }

Invoke-Validator 'readelf.exe' @('-Ws', $referencePath) 'reference-symbols'
$symbolName = if ($env:GHIDRA_GUI_UNWIND -eq '1') { 'cfi_sink' } else { 'recovered_add' }
$symbol = Get-Content -LiteralPath (Join-Path $work 'reference-symbols.txt') |
    Where-Object { $_ -match ('\s' + [regex]::Escape($symbolName) + '$') } | Select-Object -First 1
if ($null -eq $symbol) { throw "compiler reference has no $symbolName symbol" }
$functionAddress = ($symbol.Trim() -split '\s+')[1]
if ($env:GHIDRA_GUI_UNWIND -eq '1') {
    $fields = $symbol.Trim() -split '\s+'
    $first = [Convert]::ToUInt64($functionAddress, 16)
    $last = $first + [UInt64]::Parse($fields[2]) - 1
    $functionAddress = $first.ToString('x') + ':' + $last.ToString('x')
}
function Invoke-StrictDwarfCheck {
    param([string] $Sidecar, [string] $Original, [string] $Log)
    & python (Join-Path $PSScriptRoot 'check-dwarfdump.py') $Sidecar $Log --tool $strictChecker --original $Original
    if ($LASTEXITCODE -ne 0) { throw "Strict DWARF validation failed for $Sidecar. See $Log" }
}

if ($env:GHIDRA_GUI_NATIVE_ATTACHMENT -eq '1') {
    $env:FORGE_GUI_READELF = (Get-Command readelf.exe).Source
    $env:FORGE_GUI_LLVM = (Get-Command llvm-dwarfdump.exe).Source
    $env:FORGE_GUI_STRICT = $strictChecker
    $env:FORGE_GUI_POWERSHELL = (Get-Command pwsh.exe).Source
    $env:FORGE_GUI_CANCEL_VALIDATOR = Join-Path $work 'cancel-validator.exe'
    & gcc -std=c11 -O2 -Wall -Wextra -Werror -municode -static-libgcc `
        (Join-Path $repository 'src/test/native/attachment-cancel-validator.c') -o $env:FORGE_GUI_CANCEL_VALIDATOR
    if ($LASTEXITCODE -ne 0) { throw 'Cancellation validator fixture compilation failed' }
}
$runArgs = Join-Path $work 'java.args'
Write-JavaArguments $runArgs @('--enable-native-access=ALL-UNNAMED',
    '-Djava.awt.headless=false', '-Duser.language=en', '-Duser.country=US',
    "-Duser.home=$(Join-Path $work 'user')",
    "-Dapplication.settingsdir=$(Join-Path $work 'settings')",
    "-Dapplication.cachedir=$(Join-Path $work 'cache')",
    "-Dapplication.tempdir=$(Join-Path $work 'tmp')",
    "-Djava.io.tmpdir=$(Join-Path $work 'tmp')",
    '-cp', "$classes$([System.IO.Path]::PathSeparator)$classpath",
    'GuiScriptManagerSmoke', $ghidra, $module, $fixturePath, $work, $functionAddress)
$runGhidra = {
    & java "@$runArgs" 2>&1 | Tee-Object -LiteralPath (Join-Path $work 'gui.log')
    if ($LASTEXITCODE -ne 0) { throw "Windows Script Manager journey failed: $LASTEXITCODE; see $work" }
}
if ($env:GHIDRA_GUI_NATIVE_ATTACHMENT -eq '1') {
    . (Join-Path $PSScriptRoot 'windows-authorized-attachment.ps1')
    Invoke-ForgeAuthorizedAttachment $module $ghidra $env:FORGE_GUI_CANCEL_VALIDATOR $env:FORGE_GUI_LLVM $strictChecker {
        param($authorizedRuntime)
        $env:FORGE_GUI_CANCEL_MARKER = Join-Path $authorizedRuntime 'validators/readelf.exe.started'
        try { & $runGhidra }
        finally { Remove-Item Env:\FORGE_GUI_CANCEL_MARKER -ErrorAction SilentlyContinue }
    }
}
else { & $runGhidra }
if ((Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256).Hash -ne $before) {
    throw 'Windows GUI journey modified the source fixture'
}
if ($env:GHIDRA_GUI_UNWIND -eq '1') {
    foreach ($mode in @('off', 'strict', 'conditioned-no-pointers', 'conditioned-fixed')) {
        $artifact = Join-Path $work "$mode/output/fixture.dbg"
        Invoke-Validator 'readelf.exe' @('-h', '-S', '--debug-dump=frames,info,abbrev,aranges,decodedline', $artifact) "$mode-gnu"
        Invoke-Validator 'llvm-dwarfdump.exe' @('--verify', $artifact) "$mode-llvm"
        Invoke-StrictDwarfCheck $artifact $fixturePath (Join-Path $work "$mode-strict.txt")
    }
    Copy-Item -LiteralPath $referencePath -Destination (Join-Path $work 'compiler-reference')
    $referenceHash = (Get-FileHash -LiteralPath $referencePath -Algorithm SHA256).Hash
    @('windows-unwind-structural-validation=PASS',
        'gdb-linux-elf-runtime=NOT_RUN_ON_WINDOWS_HOST',
        'pinned-strict-validation=PASS',
        "source-fixture-sha256=$before",
        "compiler-reference-sha256=$referenceHash") | Add-Content -LiteralPath (Join-Path $work 'result.txt')
    Write-Output 'windows-gui-unwind-integration=PASS'
    return
}

function Test-ExportedPair {
    param([string] $work, [string] $inputElf, [string] $sidecar)
    Invoke-Validator 'readelf.exe' @('-h', '-S', '-n', $inputElf) 'input-elf'
    Invoke-Validator 'readelf.exe' @('-h', '-S', '-n', $sidecar) 'sidecar-elf'
    Invoke-Validator 'readelf.exe' @('--debug-dump=info', '--debug-dump=abbrev',
        '--debug-dump=aranges', '--debug-dump=decodedline', '--debug-dump=Ranges',
        '--debug-dump=loc', $sidecar) 'readelf-dwarf'
    Invoke-Validator 'llvm-dwarfdump.exe' @('--verify', $sidecar) 'llvm-verify'
    $inputMetadata = Get-Content -LiteralPath (Join-Path $work 'input-elf.txt')
    $outputMetadata = Get-Content -LiteralPath (Join-Path $work 'sidecar-elf.txt')
    foreach ($field in @('Class', 'Data', 'OS/ABI', 'Machine', 'Flags', 'Build ID')) {
        $pattern = '^\s*' + [regex]::Escape($field) + ':\s*(.+)$'
        $inputValue = @($inputMetadata | Where-Object { $_ -match $pattern } |
            ForEach-Object { $_.Trim() })
        $outputValue = @($outputMetadata | Where-Object { $_ -match $pattern } |
            ForEach-Object { $_.Trim() })
        if ($inputValue.Count -ne 1 -or $outputValue.Count -ne 1 -or
                $inputValue[0] -ne $outputValue[0]) {
            throw "Windows GUI sidecar ELF identity mismatch: $field"
        }
    }
    Invoke-StrictDwarfCheck $sidecar $inputElf (Join-Path $work 'strict-check.txt')
    @('windows-script-manager-structural-validation=PASS',
        'pinned-strict-validation=PASS',
        'gdb-linux-elf-runtime=NOT_RUN_ON_WINDOWS_HOST',
        "source-fixture-sha256=$before") | Add-Content -LiteralPath (Join-Path $work 'result.txt')
}
Test-ExportedPair $work (Join-Path $work "select/readonly/fixture") (Join-Path $work "select/chosen/fixture.dbg")
if ($env:GHIDRA_GUI_COMPRESSION -ne '1' -and $env:GHIDRA_GUI_GDB_LOADER -ne '1') {
    foreach ($mode in @('off', 'assembly', 'p-code', 'both')) {
        $contextCase = Join-Path $work "select/source-context/$mode"
        Test-ExportedPair $contextCase (Join-Path $work 'select/readonly/fixture') (Join-Path $contextCase 'output/fixture.dbg')
    }
    & python (Join-Path $repository 'src/test/integration/gui-context-evidence.py') (Join-Path $work 'select/source-context') --readelf readelf.exe
    if ($LASTEXITCODE -ne 0) { throw 'GUI context line evidence differs' }
    foreach ($mode in @('split', 'repeat', 'default')) {
        $sourceCase = Join-Path $work "select/source-files/$mode"
        Test-ExportedPair $sourceCase (Join-Path $work 'select/readonly/fixture') (Join-Path $sourceCase 'output/fixture.dbg')
    }
}
if ($env:GHIDRA_GUI_COMPRESSION -eq '1') {
    Invoke-Validator 'readelf.exe' @('-SW', (Join-Path $work 'select/chosen/fixture.dbg')) 'export-sections'
    if ((Get-Content -Raw (Join-Path $work 'export-sections.txt')) -notmatch
            '(?m)\.debug_info\s+PROGBITS.*\sC\s') {
        throw 'Compressed GUI export did not store compressed debug info'
    }
}
$prepared = Join-Path $work "select/attachment-prepare"
$validation = Join-Path $prepared "validation"
New-Item -ItemType Directory $validation | Out-Null
Test-ExportedPair $validation (Join-Path $prepared "fixture") (Join-Path $prepared "prepared.dbg")
& python (Join-Path $repository 'src/test/integration/coverage-report-tool.py') $ghidra $module (Join-Path $work 'select/coverage-report.json')
if ($LASTEXITCODE -ne 0) { throw 'Packaged coverage CLI validation failed' }
Write-Output "windows-gui-script-manager-integration=PASS"
