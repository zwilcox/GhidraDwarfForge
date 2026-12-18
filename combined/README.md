# Combined Java coverage

Single-run measurement for [0bc130918a9fa44995d915dfdc40565f6f89f98d](https://github.com/zwilcox/GhidraDwarfForge/commit/0bc130918a9fa44995d915dfdc40565f6f89f98d); [CI run 50251236472](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50251236472).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1054 production classes; 334 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,830/32,614) | 89.8% (26,551/29,562) |
| [JavaExec](javaexec.md) | 89.8% (29,295/32,614) | 84.0% (24,846/29,562) |
| [Headless Ghidra](headless.md) | 71.6% (23,340/32,614) | 50.7% (15,001/29,562) |
| [Native-Java integration](native-java.md) | 42.2% (13,757/32,614) | 26.2% (7,757/29,562) |
| [Windows Java](windows.md) | 29.9% (9,756/32,614) | 18.1% (5,339/29,562) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,830/32,614) / target 85% | 89.8% (26,551/29,562) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,720/25,252) / target 95% | 90.4% (22,003/24,336) / target 90% |
| fileTransactionsAndValidation | 96.6% (3,570/3,696) / target 95% | 90.3% (2,272/2,516) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `ee860345487e0d558c591a398d7c5fe7dce24eca05049cf26a553674626ea353`.

## Changed executable Java

Compared with `e17708dd4d67551e92233b7d9bb3aa084b31a522`: MEASURED.

Lines: 100.0% (20/20); branches: 86.7% (26/30).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
