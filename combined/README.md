# Combined Java coverage

Single-run measurement for [c3f310c610dffde63f04dc704bb875769b3a6afa](https://github.com/zwilcox/GhidraDwarfForge/commit/c3f310c610dffde63f04dc704bb875769b3a6afa); [CI run 49724424312](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49724424312).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

894 measured JVM sessions; 1045 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,607/32,395) | 89.8% (26,355/29,363) |
| [JavaExec](javaexec.md) | 89.8% (29,077/32,395) | 84.0% (24,665/29,363) |
| [Headless Ghidra](headless.md) | 71.5% (23,171/32,395) | 50.8% (14,904/29,363) |
| [Native-Java integration](native-java.md) | 42.4% (13,741/32,395) | 26.4% (7,746/29,363) |
| [Windows Java](windows.md) | 30.1% (9,755/32,395) | 18.2% (5,338/29,363) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,607/32,395) / target 85% | 89.8% (26,355/29,363) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,613/25,148) / target 95% | 90.4% (21,916/24,254) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,454/3,581) / target 95% | 90.2% (2,164/2,399) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `e83df751080c81c2d0e49fcd2c2ab5312a99bc1cf94b11fc76707597cadd3a6a`.

## Changed executable Java

Compared with `2dcc46b4595b715ceca6e7d54a33bef8cecd9f51`: MEASURED.

Lines: 100.0% (11/11); branches: 92.9% (26/28).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
