# Combined Java coverage

Single-run measurement for [819a9492a59d028dc00f375d3a118690c54cb3a5](https://github.com/zwilcox/GhidraDwarfForge/commit/819a9492a59d028dc00f375d3a118690c54cb3a5); [CI run 47324497443](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47324497443).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

828 measured JVM sessions; 815 production classes; 240 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (26,227/26,944) | 89.5% (22,344/24,972) |
| [JavaExec](javaexec.md) | 87.6% (23,613/26,944) | 82.7% (20,643/24,972) |
| [Headless Ghidra](headless.md) | 69.1% (18,621/26,944) | 48.8% (12,175/24,972) |
| [Native-Java integration](native-java.md) | 49.3% (13,281/26,944) | 30.4% (7,590/24,972) |
| [Windows Java](windows.md) | 34.8% (9,378/26,944) | 20.8% (5,193/24,972) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (26,227/26,944) / target 85% | 89.5% (22,344/24,972) / target 80% |
| binaryAndLocationCorrectness | 97.7% (19,542/20,007) / target 95% | 90.1% (18,104/20,095) / target 90% |
| fileTransactionsAndValidation | 96.1% (3,176/3,306) / target 95% | 90.4% (1,976/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `ed5a70652d7d595b67517bb6fbf3b17c1fc9d9255c1d48082fbd5505b63d23f8`.

## Changed executable Java

Compared with `dd935e79413288a4dc9c5bf0edc6890953a5d010`: MEASURED.

Lines: 95.8% (3,709/3,873); branches: 88.2% (3,138/3,559).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
