# Combined Java coverage

Single-run measurement for [5e4845ac9d038ab493aa48bfd3df0e85d7ca3548](https://github.com/zwilcox/GhidraDwarfForge/commit/5e4845ac9d038ab493aa48bfd3df0e85d7ca3548); [CI run 49164281447](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49164281447).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

880 measured JVM sessions; 1037 production classes; 328 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,231/32,010) | 89.8% (26,005/28,964) |
| [JavaExec](javaexec.md) | 89.7% (28,707/32,010) | 84.0% (24,328/28,964) |
| [Headless Ghidra](headless.md) | 70.8% (22,666/32,010) | 49.9% (14,459/28,964) |
| [Native-Java integration](native-java.md) | 42.8% (13,704/32,010) | 26.7% (7,740/28,964) |
| [Windows Java](windows.md) | 30.4% (9,730/32,010) | 18.4% (5,336/28,964) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,231/32,010) / target 85% | 89.8% (26,005/28,964) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,241/24,767) / target 95% | 90.4% (21,576/23,866) / target 90% |
| fileTransactionsAndValidation | 96.4% (3,450/3,577) / target 95% | 90.2% (2,154/2,388) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `2f8525058358387dbcab805bace0096fb52a373c4ec507990e17cee3b2b822fc`.

## Changed executable Java

Compared with `3772b5986f88be4cec1f634d92230ab3dd107e45`: MEASURED.

Lines: 97.8% (580/593); branches: 86.9% (612/704).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
