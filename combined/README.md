# Combined Java coverage

Single-run measurement for [ab6a6146b96efe09e368790e7a2c9e512e7883be](https://github.com/zwilcox/GhidraDwarfForge/commit/ab6a6146b96efe09e368790e7a2c9e512e7883be); [CI run 50873474257](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50873474257).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

899 measured JVM sessions; 1047 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,898/32,667) | 89.9% (26,732/29,743) |
| [JavaExec](javaexec.md) | 90.1% (29,425/32,667) | 84.3% (25,065/29,743) |
| [Headless Ghidra](headless.md) | 72.5% (23,677/32,667) | 51.3% (15,265/29,743) |
| [Native-Java integration](native-java.md) | 43.0% (14,049/32,667) | 26.9% (8,009/29,743) |
| [Windows Java](windows.md) | 30.4% (9,921/32,667) | 18.5% (5,511/29,743) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,898/32,667) / target 85% | 89.9% (26,732/29,743) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,883/25,407) / target 95% | 90.5% (22,171/24,509) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,471/3,590) / target 95% | 90.5% (2,282/2,522) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `ac6898073b0ee12dda37bb3514ed2c44126a6dbe8b49432492d85aae578c173d`.

## Changed executable Java

Compared with `64722adebd6ada68d7b9fcbd985cbb30b4cfbf84`: MEASURED.

Lines: 100.0% (183/183); branches: 91.0% (131/144).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
