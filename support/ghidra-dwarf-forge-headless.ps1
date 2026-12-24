#Requires -Version 7.0
param(
    [string] $GhidraDirectory = $env:GHIDRA_INSTALL_DIR,
    [Alias('Input', 'OriginalExecutable')] [string] $OriginalElf,
    [string] $Output,
    [switch] $GdbLoader,
    [switch] $Mmio,
    [string] $Formatters,
    [string] $CompressDebugSections = 'none',
    [string] $SourceContext = 'off',
    [string] $SourceLines,
    [string] $DecompileTimeout,
    [string] $TargetProfile,
    [string] $RawFirmware,
    [string] $FirmwareInputs,
    [ArgumentCompletions('off', 'strict', 'conditioned')] [string] $SynthesizeUnwind = 'off',
    [string] $UnwindStackSeparation,
    [ArgumentCompletions('off', 'fixed')] [string] $UnwindRelocatedPointers = 'off',
    [string] $AnnotationRecordLimit,
    [string] $AnnotationTextLimit,
    [string] $AnnotationSourceLimit,
    [string] $Import,
    [string] $ProjectDirectory,
    [string] $ProjectName,
    [string] $Program,
    [string] $Log,
    [string] $AnalysisTimeout = '120',
    [switch] $Help
)

$ErrorActionPreference = 'Stop'

function Exit-Usage([string] $Message) {
    [Console]::Error.WriteLine("ghidra-dwarf-forge-headless: $Message")
    exit 64
}

if ($Help) {
    Write-Output 'Import an ELF or PE with -Import <file>, or reopen a saved program with -ProjectDirectory <dir> -ProjectName <name> -Program <path>.'
    Write-Output "$($MyInvocation.MyCommand.Name) $($MyInvocation.MyCommand.ParameterSets[0])"
    Write-Output 'The JSON report says PARTIAL if a function failed or was left out, or if cleanup after an ELF export failed. Otherwise it says SUCCESS. Imports, thunks and unknown locations or types are only counted.'
    Write-Output 'Replacing an existing output on Windows uses a transactional rename, which needs a local NTFS volume. On ReFS, a Dev Drive or a network share, choose unused output names or an NTFS folder.'
    exit 0
}
if (-not ($IsLinux -or $IsWindows)) {
    Exit-Usage "export requires a Linux or Windows host (found $([Environment]::OSVersion.VersionString))"
}
if ($CompressDebugSections -cnotin @('none', 'zlib')) {
    Exit-Usage '-CompressDebugSections must be none or zlib'
}
if ($SynthesizeUnwind -cnotin @('off', 'strict', 'conditioned')) {
    Exit-Usage '-SynthesizeUnwind must be off, strict or conditioned'
}
if ($UnwindRelocatedPointers -cnotin @('off', 'fixed')) {
    Exit-Usage '-UnwindRelocatedPointers must be off or fixed'
}
if ($AnalysisTimeout -cnotmatch '\A[1-9][0-9]{0,9}\z' -or [long] $AnalysisTimeout -gt 2147483647) {
    Exit-Usage '-AnalysisTimeout must be an integer from 1 to 2147483647'
}
if ($SourceContext -cnotin @('off', 'assembly', 'pcode', 'both')) {
    Exit-Usage '-SourceContext must be off, assembly, pcode or both'
}
if ($PSBoundParameters.ContainsKey('TargetProfile') -and $TargetProfile -cne 'cortex-m3') {
    Exit-Usage '-TargetProfile must be cortex-m3'
}
$rawFirmwareProfiles = @('cortex-m0', 'cortex-m0plus', 'cortex-m3', 'cortex-m4', 'cortex-m4f',
    'cortex-m7', 'cortex-m7f', 'cortex-m33', 'cortex-m33f')
if ($PSBoundParameters.ContainsKey('RawFirmware') -and $rawFirmwareProfiles -cnotcontains $RawFirmware) {
    Exit-Usage '-RawFirmware must name a supported Cortex-M profile'
}
if ($PSBoundParameters.ContainsKey('FirmwareInputs') -and [string]::IsNullOrWhiteSpace($FirmwareInputs)) {
    Exit-Usage '-FirmwareInputs requires a selection file'
}
if ($PSBoundParameters.ContainsKey('DecompileTimeout')) {
    if ($DecompileTimeout -cnotmatch '\A[1-9][0-9]{0,6}\z' -or [int] $DecompileTimeout -gt 2147483) {
        Exit-Usage '-DecompileTimeout must be an integer from 1 to 2147483'
    }
}
if ($PSBoundParameters.ContainsKey('SourceLines')) {
    $sourceLineValue = 0
    if ($SourceLines -cnotmatch '^[1-9][0-9]{0,9}$' -or
            -not [int]::TryParse($SourceLines, [ref] $sourceLineValue)) {
        Exit-Usage '-SourceLines must be an integer from 1 to 2147483647'
    }
}

. (Join-Path $PSScriptRoot 'forge-java-runtime.ps1')

function Get-CanonicalPath([string] $Path, [int] $LinkDepth = 0) {
    if ($LinkDepth -gt 40) {
        throw "too many symbolic links while resolving $Path"
    }
    $full = Get-AbsoluteFilesystemPath $Path
    $parent = [IO.Path]::GetDirectoryName($full)
    if ([string]::IsNullOrEmpty($parent)) {
        return $full
    }
    $canonicalParent = Get-CanonicalPath $parent $LinkDepth
    $candidate = Join-Path $canonicalParent ([IO.Path]::GetFileName($full))
    $item = Get-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    if ($null -ne $item -and $item.LinkType -in @('SymbolicLink', 'Junction')) {
        $target = @($item.Target)[0]
        if (-not [IO.Path]::IsPathRooted($target)) {
            $target = Join-Path $canonicalParent $target
        }
        return Get-CanonicalPath $target ($LinkDepth + 1)
    }
    return $candidate
}

function Assert-LogNotAlias([string] $ProtectedPath) {
    if ([string]::IsNullOrWhiteSpace($ProtectedPath)) {
        return
    }
    $canonical = Get-CanonicalPath $ProtectedPath
    if ([string]::Equals($canonicalLog, $canonical, $pathComparison)) {
        throw "log path aliases a protected input/output file: $ProtectedPath"
    }
    if ($existingLog -and (Test-Path -LiteralPath $canonical -PathType Leaf)) {
        Encode-PathArgument $canonical 32767
    }
}

function Assert-LogNotInTree([string] $ProtectedDirectory) {
    $canonical = Get-CanonicalPath $ProtectedDirectory
    $prefix = $canonical.TrimEnd([IO.Path]::DirectorySeparatorChar) +
        [IO.Path]::DirectorySeparatorChar
    if ([string]::Equals($canonicalLog, $canonical, $pathComparison) -or
            $canonicalLog.StartsWith($prefix, $pathComparison)) {
        throw "log path is inside a protected library/project directory: $ProtectedDirectory"
    }
    if ($existingLog -and
            (Test-Path -LiteralPath $canonical -PathType Container)) {
        foreach ($file in Get-ChildItem -LiteralPath $canonical -File -Recurse -Force) {
            Assert-LogNotAlias $file.FullName
        }
    }
}

function Test-SourceBundleName([string] $Name) {
    $pattern = '^forge-src-([0-9]{6}-[0-9a-f]{64}\.c|[0-9a-f]{64}\.json)$'
    if ($env:OS -eq 'Windows_NT') { return $Name -match $pattern }
    return $Name -cmatch $pattern
}

function Assert-LogNotSourceBundle([string] $Directory) {
    $canonical = Get-CanonicalPath $Directory
    if ([string]::Equals([IO.Path]::GetDirectoryName($canonicalLog), $canonical,
            $pathComparison) -and (Test-SourceBundleName ([IO.Path]::GetFileName($canonicalLog)))) {
        throw "log path aliases the reserved source bundle namespace: $Log"
    }
    if (Test-Path -LiteralPath $canonical -PathType Container) {
        foreach ($file in Get-ChildItem -LiteralPath $canonical -Force) {
            if (Test-SourceBundleName $file.Name) { Assert-LogNotAlias $file.FullName }
        }
    }
}

function Assert-SafeLogPath {
    if ($projectMode -and [string]::IsNullOrWhiteSpace($OriginalElf)) {
        Exit-Usage '-Log in existing-project mode requires -OriginalElf so the original and default outputs can be protected; otherwise omit -Log to use a private temporary log'
    }
    if ($env:OS -eq 'Windows_NT') {
        $absoluteLog = Get-AbsoluteFilesystemPath $Log
        $root = [IO.Path]::GetPathRoot($absoluteLog)
        if ($absoluteLog.Substring($root.Length).Contains(':')) {
            Exit-Usage 'log path must not name an alternate data stream'
        }
    }
    $pathComparison = if ($env:OS -eq 'Windows_NT') {
        [StringComparison]::OrdinalIgnoreCase
    } else {
        [StringComparison]::Ordinal
    }
    $canonicalLog = Get-CanonicalPath $Log
    $existingLog = Test-Path -LiteralPath $canonicalLog -PathType Leaf
    if ((Test-Path -LiteralPath $Log) -and
            -not (Test-Path -LiteralPath $Log -PathType Leaf)) {
        Exit-Usage "log path is not a regular file: $Log"
    }
    if (-not $existingLog) {
        Get-ProtectedLogFiles
        return
    }
    $java = Get-ForgeJava $GhidraDirectory $null
    $classpath = Get-ForgeClasspath $GhidraDirectory $extension
    # Existing paths travel over stdin, so they can use the full Windows path length.
    $OutputEncoding = [Text.Encoding]::ASCII
    $PSNativeCommandUseErrorActionPreference = $false
    & {
        Encode-PathArgument $canonicalLog 32767
        Get-ProtectedLogFiles
        'END.'
    } | & $java -cp $classpath ghidradwarfforge.output.HeadlessLogIdentity
    if ($LASTEXITCODE -eq 64) { throw "log path aliases a protected input/output file: $Log" }
    if ($LASTEXITCODE -ne 0) { throw 'Java could not verify log file identity' }
}

function Get-InputMagic([string] $File) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { return '' }
    $stream = [IO.File]::OpenRead((Get-AbsoluteFilesystemPath $File))
    try {
        $reader = [IO.BinaryReader]::new($stream)
        return [Convert]::ToHexString($reader.ReadBytes(4))
    }
    finally { $stream.Dispose() }
}

function Get-PeDefaultLeaf([string] $File) {
    $java = Get-ForgeJava $GhidraDirectory $null
    $classpath = Get-ForgeClasspath $GhidraDirectory $extension
    $encoded = & $java -cp $classpath ghidradwarfforge.pe.PeOutputName (Get-AbsoluteFilesystemPath $File)
    if ($LASTEXITCODE -ne 0) { throw "cannot resolve the original PE's default PDB name" }
    return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
}

function Get-ProtectedLogFiles {
    $selectedInput = if ([string]::IsNullOrWhiteSpace($OriginalElf)) { $Import } else { $OriginalElf }
    $selectedOutput = $Output
    if ([string]::IsNullOrWhiteSpace($selectedOutput) -and
            -not [string]::IsNullOrWhiteSpace($selectedInput)) {
        if (-not $RawFirmware -and (Get-InputMagic $selectedInput) -like '4D5A*') {
            $selectedOutput = Join-Path (Split-Path -Parent (Get-AbsoluteFilesystemPath $selectedInput)) (Get-PeDefaultLeaf $selectedInput)
        }
        else {
            $selectedOutput = "$selectedInput.dbg"
        }
    }
    foreach ($protected in @($Import, $OriginalElf, $selectedOutput,
            $Formatters, $headless, $PSCommandPath)) {
        Assert-LogNotAlias $protected
    }
    if (-not [string]::IsNullOrWhiteSpace($selectedOutput)) {
        Assert-LogNotAlias "$selectedOutput.c"
        Assert-LogNotAlias "$selectedOutput.gdb.py"
        Assert-LogNotAlias "$selectedOutput.unwind.json"
        Assert-LogNotAlias "$selectedOutput.firmware.json"
        Assert-LogNotAlias "$selectedOutput.mmio.json"
        $formatterHasher = [Security.Cryptography.SHA256]::Create()
        try {
            $formatterHash = [BitConverter]::ToString($formatterHasher.ComputeHash(
                [Text.Encoding]::UTF8.GetBytes([IO.Path]::GetFileName($selectedOutput)))).Replace('-', '').ToLowerInvariant()
        }
        finally { $formatterHasher.Dispose() }
        $formatterDirectory = [IO.Path]::GetDirectoryName((Get-AbsoluteFilesystemPath $selectedOutput))
        Assert-LogNotAlias (Join-Path $formatterDirectory "forge_formatters_$formatterHash.py")
        Assert-LogNotSourceBundle $formatterDirectory
    }
    if ($projectMode) {
        Assert-LogNotAlias (Join-Path $ProjectDirectory "$ProjectName.gpr")
        Assert-LogNotAlias (Join-Path $ProjectDirectory "$ProjectName.lock")
        Assert-LogNotInTree (Join-Path $ProjectDirectory "$ProjectName.rep")
    }
    Assert-LogNotInTree (Join-Path $PSScriptRoot '..\os')
    Assert-LogNotInTree (Join-Path $PSScriptRoot '..\lib')
    Assert-LogNotInTree (Join-Path $GhidraDirectory 'Ghidra\Extensions\GhidraDwarfForge\os')
    Assert-LogNotInTree (Join-Path $GhidraDirectory 'Ghidra\Extensions\GhidraDwarfForge\lib')
}

if ([string]::IsNullOrWhiteSpace($GhidraDirectory)) {
    Exit-Usage '-GhidraDirectory or GHIDRA_INSTALL_DIR is required'
}
$importMode = -not [string]::IsNullOrWhiteSpace($Import)
$projectValues = @($ProjectDirectory, $ProjectName, $Program) |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$projectMode = $projectValues.Count -ne 0
if ([int]$importMode + [int]$projectMode -ne 1) {
    Exit-Usage 'select exactly one of -Import or existing-project mode'
}
if ($projectMode -and $projectValues.Count -ne 3) {
    Exit-Usage 'existing-project mode requires -ProjectDirectory, -ProjectName, and -Program'
}
if ($projectMode -and $ProjectName -match '[/\\]') {
    Exit-Usage '-ProjectName must not contain a path separator'
}
if ($RawFirmware) {
    if (-not $projectMode -or [string]::IsNullOrWhiteSpace($OriginalElf)) {
        Exit-Usage '-RawFirmware requires existing-project mode and -Input'
    }
    if (-not $Program.StartsWith('/')) {
        Exit-Usage 'raw -Program must be an absolute project path'
    }
    if ($TargetProfile -or $Formatters -or $GdbLoader) {
        Exit-Usage 'raw mode cannot combine -TargetProfile, -Formatters or -GdbLoader'
    }
    if ($SynthesizeUnwind -cne 'off' -or $UnwindStackSeparation -or $UnwindRelocatedPointers -cne 'off') {
        Exit-Usage 'raw mode does not support unwind synthesis'
    }
}
elseif ($FirmwareInputs) {
    Exit-Usage '-FirmwareInputs requires -RawFirmware'
}
if ($FirmwareInputs -and $Log) {
    Exit-Usage '-FirmwareInputs requires a private temporary log; omit -Log to protect every selected input'
}

$launcherName = if ($IsWindows) { 'analyzeHeadless.bat' } else { 'analyzeHeadless' }
$headless = Join-Path (Join-Path $GhidraDirectory 'support') $launcherName
$requiredFiles = @($headless)
foreach ($required in $requiredFiles) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        Exit-Usage "required file does not exist: $required"
    }
}

$extension = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $extension 'lib/GhidraDwarfForge.jar') -PathType Leaf)) {
    $extension = Join-Path $GhidraDirectory 'Ghidra/Extensions/GhidraDwarfForge'
}

$temporaryRoot = $null
$requestedLog = $null
$keepsLog = -not [string]::IsNullOrWhiteSpace($Log)
$sessionKeepsLog = $env:FORGE_EXPORT_KEEPS_LOG
$sessionMask = $env:FORGE_EXPORT_UMASK
if (-not [string]::IsNullOrWhiteSpace($Log)) {
    try {
        $logParent = Split-Path -Parent (Get-AbsoluteFilesystemPath $Log)
        if (-not (Test-Path -LiteralPath $logParent -PathType Container)) {
            Exit-Usage "log directory does not exist: $logParent"
        }
        Assert-SafeLogPath
        if ($projectMode -or (Get-InputMagic $Import) -like '4D5A*') {
            if (Get-Item -LiteralPath $Log -Force -ErrorAction SilentlyContinue) {
                Exit-Usage "existing-project mode or PE import requires a new log file: $Log"
            }
            $requestedLog = Get-AbsoluteFilesystemPath $Log
        }
    }
    catch {
        Exit-Usage "cannot validate log path: $($_.Exception.Message)"
    }
}

try {
    $exportOptions = @('--export')
    if (-not [string]::IsNullOrWhiteSpace($OriginalElf)) {
        $exportOptions += @('--input', $OriginalElf)
    }
    if (-not [string]::IsNullOrWhiteSpace($Output)) {
        $exportOptions += @('--output', $Output)
    }
    if (-not [string]::IsNullOrWhiteSpace($Formatters)) {
        $exportOptions += @("--formatters=$Formatters")
    }
    if ($GdbLoader) {
        $exportOptions += @('--gdb-loader')
    }
    if ($Mmio) {
        $exportOptions += @('--mmio')
    }
    if ($CompressDebugSections -eq 'zlib') {
        $exportOptions += @('--compress-debug-sections=zlib')
    }
    if ($SynthesizeUnwind -cne 'off') {
        $exportOptions += @("--synthesize-unwind=$SynthesizeUnwind")
    }
    if ($PSBoundParameters.ContainsKey('UnwindStackSeparation')) {
        $exportOptions += @("--unwind-stack-separation=$UnwindStackSeparation")
    }
    if ($UnwindRelocatedPointers -cne 'off') {
        $exportOptions += @("--unwind-relocated-pointers=$UnwindRelocatedPointers")
    }
    if ($SourceContext -cne 'off') {
        $exportOptions += @("--source-context=$SourceContext")
    }
    if ($PSBoundParameters.ContainsKey('DecompileTimeout')) {
        $exportOptions += @("--decompile-timeout=$DecompileTimeout")
    }
    if ($PSBoundParameters.ContainsKey('SourceLines')) {
        $exportOptions += @("--source-lines=$SourceLines")
    }
    if ($PSBoundParameters.ContainsKey('TargetProfile')) {
        $exportOptions += @("--target-profile=$TargetProfile")
    }
    if ($RawFirmware) {
        $exportOptions += @("--raw-firmware=$RawFirmware")
    }
    if ($FirmwareInputs) {
        $exportOptions += @("--firmware-inputs=$FirmwareInputs")
    }
    foreach ($entry in @(
        @('AnnotationRecordLimit', 'annotation-record-limit'),
        @('AnnotationTextLimit', 'annotation-text-limit'),
        @('AnnotationSourceLimit', 'annotation-source-limit')
    )) {
        if ($PSBoundParameters.ContainsKey($entry[0])) {
            $exportOptions += @("--$($entry[1])=$($PSBoundParameters[$entry[0]])")
        }
    }

    $projectBase = $env:FORGE_GHIDRA_PROJECT_TMPDIR
    if ([string]::IsNullOrEmpty($projectBase)) {
        $projectBase = [IO.Path]::GetTempPath()
        if ((Get-AbsoluteFilesystemPath $projectBase) -match '(?:^|[\\/])\.') {
            $projectBase = if ($IsWindows) {
                Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Temp'
            } else { '/tmp' }
        }
    }
    $projectBase = (Resolve-Path -LiteralPath $projectBase).ProviderPath
    if ($projectBase -match '(?:^|[\\/])\.') {
        throw "Ghidra project temporary directory contains a hidden component: $projectBase"
    }
    if ($importMode) {
        if (-not (Test-Path -LiteralPath $Import -PathType Leaf)) {
            Exit-Usage "import executable does not exist: $Import"
        }
        $loader = switch -Wildcard (Get-InputMagic $Import) {
            '7F454C46' { 'ElfLoader' }
            '4D5A*' { 'PeLoader' }
            default { Exit-Usage 'unsupported executable format for import: expected ELF or PE' }
        }
        if ([string]::IsNullOrWhiteSpace($OriginalElf)) {
            $exportOptions += @('--input', $Import)
        }
        $headlessArguments = @(
            '-deleteProject',
            '-import', $Import, '-loader', $loader,
            '-analysisTimeoutPerFile', "$AnalysisTimeout",
            '-postScript', 'GhidraDwarfForge.java'
        ) + $exportOptions
    }
    else {
        if (-not (Test-Path -LiteralPath $ProjectDirectory -PathType Container)) {
            Exit-Usage "project directory does not exist: $ProjectDirectory"
        }
        $savedProgram = $Program
        if (-not $savedProgram.StartsWith('/')) { $savedProgram = '/' + $savedProgram }
        $headlessArguments = @(
            '-deleteProject', '-noanalysis',
            '-postScript', 'GhidraDwarfForgeReadOnly.java',
            (Get-AbsoluteFilesystemPath $ProjectDirectory), $ProjectName, $savedProgram
        ) + $exportOptions
    }

    if ($IsLinux) {
        $template = Join-Path $projectBase 'ghidra-dwarf-forge-headless-wrapper-XXXXXXXX'
        $directory = & mktemp -d -- $template
        if ($LASTEXITCODE -ne 0) { throw 'could not create a private Ghidra project directory' }
        $temporaryRoot = $directory
    }
    else {
        $directory = Join-Path $projectBase "ghidra-dwarf-forge-headless-wrapper-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $directory | Out-Null
        $temporaryRoot = $directory
    }
    $headlessArguments = @($temporaryRoot, 'GhidraDwarfForgeHeadless') + $headlessArguments
    if ($null -ne $requestedLog -or [string]::IsNullOrWhiteSpace($Log)) {
        $Log = Join-Path $temporaryRoot 'transcript.log'
    }
    # A log that the user keeps also lists the PE locations that a large report only counts.
    $env:FORGE_EXPORT_KEEPS_LOG = if ($keepsLog) { '1' } else { '0' }
    # Ghidra's Unix launcher sets its own umask before starting the export JVM.
    if ($IsLinux) { $env:FORGE_EXPORT_UMASK = & sh -c umask }
    & $headless @headlessArguments 2>&1 | Tee-Object -LiteralPath $Log
    $headlessStatus = $LASTEXITCODE
    if ($null -ne $requestedLog) {
        [IO.File]::Copy($Log, $requestedLog, $false)
    }
    $reportLines = @(Get-Content -LiteralPath $Log | Where-Object {
        $_ -cmatch '^(?:INFO|ERROR)[ \t]+GhidraDwarfForge\.java>[ \t]+GhidraDwarfForge report: '
    })
    if ($reportLines.Count -ne 1) {
        [Console]::Error.WriteLine(
            "ghidra-dwarf-forge-headless: expected one export report, found $($reportLines.Count)")
        exit 12
    }
    $marker = 'GhidraDwarfForge report: '
    $line = $reportLines[0]
    $payload = $line.Substring($line.IndexOf($marker, [StringComparison]::Ordinal) + $marker.Length).Trim()
    $suffix = ' (GhidraScript)'
    if ($payload.EndsWith($suffix, [StringComparison]::Ordinal)) {
        $payload = $payload.Substring(0, $payload.Length - $suffix.Length)
    }
    $reportFile = Join-Path $temporaryRoot 'export-report.json'
    [IO.File]::WriteAllText($reportFile, $payload, [Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot 'ghidra-dwarf-forge-report.ps1') -ReportFile $reportFile -TerminalStatus `
        -GhidraDirectory $GhidraDirectory -ExtensionDirectory $extension
    switch ($LASTEXITCODE) {
        0 {
            if ($headlessStatus -ne 0) {
                [Console]::Error.WriteLine("ghidra-dwarf-forge-headless: Ghidra exited $headlessStatus after a completed export")
                exit 12
            }
            exit 0
        }
        10 { exit 10 }
        11 { exit 11 }
        default { exit 12 }
    }
}
catch {
    [Console]::Error.WriteLine("ghidra-dwarf-forge-headless: $($_.Exception.Message)")
    exit 12
}
finally {
    $env:FORGE_EXPORT_KEEPS_LOG = $sessionKeepsLog
    $env:FORGE_EXPORT_UMASK = $sessionMask
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot)) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}
