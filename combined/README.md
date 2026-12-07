# Combined Java coverage

Single-run measurement for [04912b08f2ba0b971e43f37ef905abd1d3fab6d8](https://github.com/zwilcox/GhidraDwarfForge/commit/04912b08f2ba0b971e43f37ef905abd1d3fab6d8); [CI run 47914570882](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47914570882).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

858 measured JVM sessions; 946 production classes; 303 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (28,532/29,309) | 89.7% (23,936/26,686) |
| [JavaExec](javaexec.md) | 89.4% (26,203/29,309) | 84.0% (22,416/26,686) |
| [Headless Ghidra](headless.md) | 67.4% (19,745/29,309) | 47.3% (12,617/26,686) |
| [Native-Java integration](native-java.md) | 46.7% (13,690/29,309) | 29.0% (7,737/26,686) |
| [Windows Java](windows.md) | 33.2% (9,716/29,309) | 20.0% (5,331/26,686) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (28,532/29,309) / target 85% | 89.7% (23,936/26,686) / target 80% |
| binaryAndLocationCorrectness | 97.6% (21,749/22,273) / target 95% | 90.4% (19,639/21,730) / target 90% |
| fileTransactionsAndValidation | 96.2% (3,243/3,370) / target 95% | 90.0% (2,022/2,246) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `da04f5e9ea7413d00f3f6ac3c3945514d2c1f7f28adfc68d6e0d79550fc79e65`.

## Changed executable Java

Compared with `73424c5eae2b4d7bea6caf42c66b2231234ce6f9`: MEASURED.

Lines: 93.5% (773/827); branches: 86.3% (556/644).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
