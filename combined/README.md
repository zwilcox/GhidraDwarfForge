# Combined Java coverage

Single-run measurement for [5f972f4a3c63ff81d8bfe53334390f354a36657e](https://github.com/zwilcox/GhidraDwarfForge/commit/5f972f4a3c63ff81d8bfe53334390f354a36657e); [CI run 51468010994](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/51468010994).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1051 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.7% (32,152/32,920) | 89.9% (26,947/29,958) |
| [JavaExec](javaexec.md) | 90.2% (29,685/32,920) | 84.5% (25,313/29,958) |
| [Headless Ghidra](headless.md) | 72.3% (23,816/32,920) | 51.3% (15,355/29,958) |
| [Native-Java integration](native-java.md) | 42.9% (14,107/32,920) | 26.8% (8,040/29,958) |
| [Windows Java](windows.md) | 30.3% (9,972/32,920) | 18.5% (5,535/29,958) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.7% (32,152/32,920) / target 85% | 89.9% (26,947/29,958) / target 80% |
| binaryAndLocationCorrectness | 98.0% (25,023/25,544) / target 95% | 90.5% (22,273/24,609) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,520/3,639) / target 95% | 90.7% (2,323/2,560) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `73750e39cbfae300f3e1252fbaad579a95bc2a1cf0b3b3680c4a0e108364955b`.

## Changed executable Java

Compared with `ebc27cf7af4a970c80ac728228565f87da2ee3c0`: MEASURED.

Lines: 97.8% (222/227); branches: 95.7% (202/211).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
