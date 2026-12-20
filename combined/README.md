# Combined Java coverage

Single-run measurement for [1f0abfd02ea962744912b25b59e3936fc906ba8e](https://github.com/zwilcox/GhidraDwarfForge/commit/1f0abfd02ea962744912b25b59e3936fc906ba8e); [CI run 50551709726](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50551709726).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1057 production classes; 336 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,991/32,776) | 89.9% (26,697/29,712) |
| [JavaExec](javaexec.md) | 90.0% (29,486/32,776) | 84.2% (25,017/29,712) |
| [Headless Ghidra](headless.md) | 71.5% (23,451/32,776) | 50.8% (15,090/29,712) |
| [Native-Java integration](native-java.md) | 42.7% (13,993/32,776) | 26.8% (7,975/29,712) |
| [Windows Java](windows.md) | 30.3% (9,922/32,776) | 18.5% (5,487/29,712) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,991/32,776) / target 85% | 89.9% (26,697/29,712) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,873/25,406) / target 95% | 90.4% (22,133/24,470) / target 90% |
| fileTransactionsAndValidation | 96.6% (3,578/3,704) / target 95% | 90.4% (2,288/2,532) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `1e120a43db1130b2e30143b077469802f20e09454ec71e77217675da1b40f47d`.

## Changed executable Java

Compared with `21200be1da410e0ac34dd044a1c490cc92de38e3`: MEASURED.

Lines: 100.0% (9/9); branches: 94.4% (17/18).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
