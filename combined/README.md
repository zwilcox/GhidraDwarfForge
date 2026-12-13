# Combined Java coverage

Single-run measurement for [cf6ad30276d03b9dc30b3da9cfacbcdec9eb1a08](https://github.com/zwilcox/GhidraDwarfForge/commit/cf6ad30276d03b9dc30b3da9cfacbcdec9eb1a08); [CI run 49043958352](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49043958352).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

868 measured JVM sessions; 981 production classes; 311 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.5% (29,541/30,297) | 89.8% (24,587/27,379) |
| [JavaExec](javaexec.md) | 89.6% (27,159/30,297) | 84.2% (23,044/27,379) |
| [Headless Ghidra](headless.md) | 67.7% (20,520/30,297) | 47.4% (12,965/27,379) |
| [Native-Java integration](native-java.md) | 45.2% (13,696/30,297) | 28.3% (7,738/27,379) |
| [Windows Java](windows.md) | 32.1% (9,722/30,297) | 19.5% (5,332/27,379) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.5% (29,541/30,297) / target 85% | 89.8% (24,587/27,379) / target 80% |
| binaryAndLocationCorrectness | 97.8% (22,664/23,167) / target 95% | 90.5% (20,226/22,353) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,337/3,464) / target 95% | 90.1% (2,086/2,316) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `16d4674fae4ae4e403f6331c66526bf92886c1f19800701c2fbb6ad1317eb55e`.

## Changed executable Java

Compared with `410ce0a6f175ab7a929f8297ec09464569164c0f`: MEASURED.

Lines: 100.0% (2/2); branches: 100.0% (2/2).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
