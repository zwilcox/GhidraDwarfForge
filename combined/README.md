# Combined Java coverage

Single-run measurement for [35a2ee4cdf17417cff2bdf0a57e8619c86a45b76](https://github.com/zwilcox/GhidraDwarfForge/commit/35a2ee4cdf17417cff2bdf0a57e8619c86a45b76); [CI run 47773959230](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47773959230).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

842 measured JVM sessions; 872 production classes; 277 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.4% (27,056/27,784) | 89.6% (22,864/25,531) |
| [JavaExec](javaexec.md) | 89.3% (24,810/27,784) | 83.8% (21,385/25,531) |
| [Headless Ghidra](headless.md) | 68.1% (18,934/27,784) | 47.9% (12,231/25,531) |
| [Native-Java integration](native-java.md) | 48.6% (13,501/27,784) | 29.9% (7,645/25,531) |
| [Windows Java](windows.md) | 34.3% (9,531/27,784) | 20.5% (5,246/25,531) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.4% (27,056/27,784) / target 85% | 89.6% (22,864/25,531) / target 80% |
| binaryAndLocationCorrectness | 97.7% (20,411/20,896) / target 95% | 90.2% (18,640/20,672) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,137/3,258) / target 95% | 90.2% (1,970/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `94a88b9f8c4068f4ee7fb0db4d6e46bea9f0003885442556d0826e5fb0287f53`.

## Changed executable Java

Compared with `765cb3dec44d3b4d37d1be0919ec4eaf6a7f50e1`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
