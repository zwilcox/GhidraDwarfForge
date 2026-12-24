# Combined Java coverage

Single-run measurement for [5956c6eabe2159ee0f2169e671307d7b46580cc2](https://github.com/zwilcox/GhidraDwarfForge/commit/5956c6eabe2159ee0f2169e671307d7b46580cc2); [CI run 51498853912](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/51498853912).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1051 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.7% (32,156/32,924) | 90.0% (26,963/29,974) |
| [JavaExec](javaexec.md) | 90.2% (29,689/32,924) | 84.5% (25,331/29,974) |
| [Headless Ghidra](headless.md) | 72.4% (23,825/32,924) | 51.3% (15,377/29,974) |
| [Native-Java integration](native-java.md) | 42.9% (14,111/32,924) | 26.9% (8,051/29,974) |
| [Windows Java](windows.md) | 30.3% (9,976/32,924) | 18.5% (5,550/29,974) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.7% (32,156/32,924) / target 85% | 90.0% (26,963/29,974) / target 80% |
| binaryAndLocationCorrectness | 98.0% (25,025/25,546) / target 95% | 90.5% (22,283/24,619) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,522/3,641) / target 95% | 90.8% (2,329/2,566) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `21822e3fe2293533e776708540b1dec63793e25601dea6e730875d72e6f49b20`.

## Changed executable Java

Compared with `5f972f4a3c63ff81d8bfe53334390f354a36657e`: MEASURED.

Lines: 100.0% (24/24); branches: 98.5% (65/66).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
