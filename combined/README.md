# Combined Java coverage

Single-run measurement for [64722adebd6ada68d7b9fcbd985cbb30b4cfbf84](https://github.com/zwilcox/GhidraDwarfForge/commit/64722adebd6ada68d7b9fcbd985cbb30b4cfbf84); [CI run 50834114472](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50834114472).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

899 measured JVM sessions; 1043 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,817/32,585) | 89.9% (26,657/29,659) |
| [JavaExec](javaexec.md) | 90.1% (29,348/32,585) | 84.3% (24,991/29,659) |
| [Headless Ghidra](headless.md) | 72.6% (23,673/32,585) | 51.4% (15,234/29,659) |
| [Native-Java integration](native-java.md) | 43.0% (14,005/32,585) | 26.9% (7,979/29,659) |
| [Windows Java](windows.md) | 30.4% (9,891/32,585) | 18.5% (5,477/29,659) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,817/32,585) / target 85% | 89.9% (26,657/29,659) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,803/25,327) / target 95% | 90.5% (22,098/24,427) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,474/3,592) / target 95% | 90.5% (2,282/2,522) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `5cc1075f8ae3b547276bc21c47a55e4460d3b3b36305efc7dd6d8ddb58de715c`.

## Changed executable Java

Compared with `c2783e6614c62121bf1f1d45424b764a6acfe131`: MEASURED.

Lines: 100.0% (60/60); branches: 100.0% (62/62).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
