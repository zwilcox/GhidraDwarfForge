# Combined Java coverage

Single-run measurement for [68625b08c90bf29379d12c07a56a0765a61e54b1](https://github.com/zwilcox/GhidraDwarfForge/commit/68625b08c90bf29379d12c07a56a0765a61e54b1); [CI run 49240844118](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49240844118).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

894 measured JVM sessions; 1045 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,581/32,369) | 89.8% (26,339/29,347) |
| [JavaExec](javaexec.md) | 89.7% (29,051/32,369) | 84.0% (24,648/29,347) |
| [Headless Ghidra](headless.md) | 71.5% (23,152/32,369) | 50.8% (14,902/29,347) |
| [Native-Java integration](native-java.md) | 42.4% (13,722/32,369) | 26.4% (7,744/29,347) |
| [Windows Java](windows.md) | 30.1% (9,736/32,369) | 18.2% (5,336/29,347) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,581/32,369) / target 85% | 89.8% (26,339/29,347) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,587/25,122) / target 95% | 90.4% (21,900/24,238) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,454/3,581) / target 95% | 90.2% (2,164/2,399) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `d4167b9555527137181e075b7d85ce971d9590a9fc4dd845b1d29185bf866035`.

## Changed executable Java

Compared with `60314ed37f002e6b1aa5b3912981e67bab48ece1`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
