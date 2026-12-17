# Combined Java coverage

Single-run measurement for [edb3f8add5c5a9e625bd141926d3b0b5c128d7a8](https://github.com/zwilcox/GhidraDwarfForge/commit/edb3f8add5c5a9e625bd141926d3b0b5c128d7a8); [CI run 50128939323](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50128939323).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1046 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,716/32,500) | 89.8% (26,448/29,448) |
| [JavaExec](javaexec.md) | 89.8% (29,185/32,500) | 84.1% (24,757/29,448) |
| [Headless Ghidra](headless.md) | 71.5% (23,232/32,500) | 50.7% (14,931/29,448) |
| [Native-Java integration](native-java.md) | 42.3% (13,744/32,500) | 26.3% (7,747/29,448) |
| [Windows Java](windows.md) | 30.0% (9,756/32,500) | 18.1% (5,339/29,448) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,716/32,500) / target 85% | 89.8% (26,448/29,448) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,707/25,239) / target 95% | 90.4% (22,002/24,334) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,469/3,595) / target 95% | 90.3% (2,171/2,404) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `b0d244bddb9ec07c89a91e440e10703c654dddbae97bd2d0d5fefded849e63d4`.

## Changed executable Java

Compared with `938aba375bbd607f0e0b18047f5f8926331e0122`: MEASURED.

Lines: 100.0% (29/29); branches: 95.0% (19/20).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
