# Combined Java coverage

Single-run measurement for [3c1456c6ac3b66aebe0bc4c82c0f9726a3c56641](https://github.com/zwilcox/GhidraDwarfForge/commit/3c1456c6ac3b66aebe0bc4c82c0f9726a3c56641); [CI run 49929065356](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49929065356).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

899 measured JVM sessions; 1046 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,656/32,444) | 89.8% (26,395/29,399) |
| [JavaExec](javaexec.md) | 89.8% (29,127/32,444) | 84.0% (24,705/29,399) |
| [Headless Ghidra](headless.md) | 71.5% (23,202/32,444) | 50.7% (14,916/29,399) |
| [Native-Java integration](native-java.md) | 42.4% (13,742/32,444) | 26.4% (7,747/29,399) |
| [Windows Java](windows.md) | 30.1% (9,756/32,444) | 18.2% (5,339/29,399) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,656/32,444) / target 85% | 89.8% (26,395/29,399) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,657/25,192) / target 95% | 90.4% (21,953/24,288) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,459/3,586) / target 95% | 90.3% (2,167/2,401) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `17038de922a0866041996fe5d8f497d362cab26f96f6922d8f6f72a28bbad3e0`.

## Changed executable Java

Compared with `9b4cba2eae6cec92a81c8d2cde3cfb10ab66fb7a`: MEASURED.

Lines: 100.0% (10/10); branches: 87.5% (14/16).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
