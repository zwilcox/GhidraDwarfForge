# Combined Java coverage

Single-run measurement for [64581f80581ebd732d2791aa22ca5a836822eb24](https://github.com/zwilcox/GhidraDwarfForge/commit/64581f80581ebd732d2791aa22ca5a836822eb24); [CI run 50038804776](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50038804776).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1046 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,696/32,480) | 89.8% (26,436/29,436) |
| [JavaExec](javaexec.md) | 89.8% (29,166/32,480) | 84.1% (24,745/29,436) |
| [Headless Ghidra](headless.md) | 71.5% (23,213/32,480) | 50.7% (14,922/29,436) |
| [Native-Java integration](native-java.md) | 42.3% (13,742/32,480) | 26.3% (7,747/29,436) |
| [Windows Java](windows.md) | 30.0% (9,756/32,480) | 18.1% (5,339/29,436) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,696/32,480) / target 85% | 89.8% (26,436/29,436) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,687/25,219) / target 95% | 90.4% (21,990/24,322) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,469/3,595) / target 95% | 90.3% (2,171/2,404) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `1df02792d15f615cee00c42abab39ca96dd2dbc5ee9e12c02403e0f76e9a41a5`.

## Changed executable Java

Compared with `e12441a19083e03f0a959fb17d3afce0110bf806`: MEASURED.

Lines: 100.0% (9/9); branches: 100.0% (2/2).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
