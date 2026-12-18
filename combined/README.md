# Combined Java coverage

Single-run measurement for [e6a53cd7b7fed8c56891a9a9bd97952b2f193f92](https://github.com/zwilcox/GhidraDwarfForge/commit/e6a53cd7b7fed8c56891a9a9bd97952b2f193f92); [CI run 50281468391](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50281468391).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1057 production classes; 336 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,959/32,744) | 89.8% (26,651/29,665) |
| [JavaExec](javaexec.md) | 89.9% (29,423/32,744) | 84.1% (24,944/29,665) |
| [Headless Ghidra](headless.md) | 71.6% (23,436/32,744) | 50.8% (15,071/29,665) |
| [Native-Java integration](native-java.md) | 42.7% (13,981/32,744) | 26.9% (7,971/29,665) |
| [Windows Java](windows.md) | 30.3% (9,911/32,744) | 18.5% (5,485/29,665) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,959/32,744) / target 85% | 89.8% (26,651/29,665) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,849/25,382) / target 95% | 90.4% (22,103/24,439) / target 90% |
| fileTransactionsAndValidation | 96.6% (3,570/3,696) / target 95% | 90.3% (2,272/2,516) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `59e0dd07d754bfb124cd629cae3771e2abfdfd29819e0f7a9db406eeac8b451c`.

## Changed executable Java

Compared with `0bc130918a9fa44995d915dfdc40565f6f89f98d`: MEASURED.

Lines: 98.5% (131/133); branches: 92.4% (97/105).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
