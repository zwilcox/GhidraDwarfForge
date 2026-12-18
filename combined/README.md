# Combined Java coverage

Single-run measurement for [24f11e1ad1fca4073c8e6426f212cc7b1178b87d](https://github.com/zwilcox/GhidraDwarfForge/commit/24f11e1ad1fca4073c8e6426f212cc7b1178b87d); [CI run 50206538860](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50206538860).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1054 production classes; 334 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,815/32,599) | 89.8% (26,528/29,536) |
| [JavaExec](javaexec.md) | 89.8% (29,280/32,599) | 84.0% (24,823/29,536) |
| [Headless Ghidra](headless.md) | 71.6% (23,327/32,599) | 50.8% (14,991/29,536) |
| [Native-Java integration](native-java.md) | 42.2% (13,744/32,599) | 26.2% (7,747/29,536) |
| [Windows Java](windows.md) | 29.9% (9,756/32,599) | 18.1% (5,339/29,536) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,815/32,599) / target 85% | 89.8% (26,528/29,536) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,720/25,252) / target 95% | 90.4% (22,003/24,336) / target 90% |
| fileTransactionsAndValidation | 96.6% (3,555/3,681) / target 95% | 90.4% (2,250/2,490) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `4ef3b01605ff6c394f4c57cf4e447ce61b7b4f021df227994ac07acacce1c4b4`.

## Changed executable Java

Compared with `80ba0e312bcf3f05b3005431f53f831895ed307c`: MEASURED.

Lines: 100.0% (115/115); branches: 90.4% (94/104).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
