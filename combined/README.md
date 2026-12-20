# Combined Java coverage

Single-run measurement for [d8405a7cdf0519b93ac6bcc24b5892bf0daa0cfb](https://github.com/zwilcox/GhidraDwarfForge/commit/d8405a7cdf0519b93ac6bcc24b5892bf0daa0cfb); [CI run 50664116984](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50664116984).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

899 measured JVM sessions; 1042 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,805/32,573) | 89.9% (26,651/29,653) |
| [JavaExec](javaexec.md) | 90.1% (29,337/32,573) | 84.3% (24,984/29,653) |
| [Headless Ghidra](headless.md) | 72.6% (23,664/32,573) | 51.4% (15,230/29,653) |
| [Native-Java integration](native-java.md) | 43.0% (13,997/32,573) | 26.9% (7,975/29,653) |
| [Windows Java](windows.md) | 30.3% (9,883/32,573) | 18.5% (5,477/29,653) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,805/32,573) / target 85% | 89.9% (26,651/29,653) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,792/25,316) / target 95% | 90.5% (22,092/24,421) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,473/3,591) / target 95% | 90.5% (2,282/2,522) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `fc1d0503d5dd76d9d0c7af6ed04b61bf04c2c42bd0119527beac5e82f0a35fc0`.

## Changed executable Java

Compared with `f71724e1204987c01a3ae4c364c87af193d99366`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
