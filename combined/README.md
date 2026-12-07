# Combined Java coverage

Single-run measurement for [73424c5eae2b4d7bea6caf42c66b2231234ce6f9](https://github.com/zwilcox/GhidraDwarfForge/commit/73424c5eae2b4d7bea6caf42c66b2231234ce6f9); [CI run 47878181551](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47878181551).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

842 measured JVM sessions; 918 production classes; 289 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.5% (28,014/28,746) | 89.8% (23,522/26,204) |
| [JavaExec](javaexec.md) | 89.6% (25,768/28,746) | 84.1% (22,043/26,204) |
| [Headless Ghidra](headless.md) | 65.9% (18,934/28,746) | 46.7% (12,231/26,204) |
| [Native-Java integration](native-java.md) | 47.0% (13,501/28,746) | 29.2% (7,645/26,204) |
| [Windows Java](windows.md) | 33.2% (9,531/28,746) | 20.0% (5,246/26,204) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.5% (28,014/28,746) / target 85% | 89.8% (23,522/26,204) / target 80% |
| binaryAndLocationCorrectness | 97.8% (21,369/21,858) / target 95% | 90.4% (19,298/21,345) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,137/3,258) / target 95% | 90.2% (1,970/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `f53c70a4f7155b67667b6f56f1aa434c6f821334667641379f5dae13955726a2`.

## Changed executable Java

Compared with `05aac215088e093cb20b4e1565247f00d399aa36`: MEASURED.

Lines: 99.5% (631/634); branches: 98.6% (502/509).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
