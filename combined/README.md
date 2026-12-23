# Combined Java coverage

Single-run measurement for [f358a804284f62f4d92dd2dd1ee871c5957ebeab](https://github.com/zwilcox/GhidraDwarfForge/commit/f358a804284f62f4d92dd2dd1ee871c5957ebeab); [CI run 51242235133](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/51242235133).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1049 production classes; 340 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.7% (32,028/32,794) | 89.9% (26,806/29,817) |
| [JavaExec](javaexec.md) | 90.1% (29,554/32,794) | 84.3% (25,139/29,817) |
| [Headless Ghidra](headless.md) | 72.5% (23,776/32,794) | 51.4% (15,317/29,817) |
| [Native-Java integration](native-java.md) | 42.9% (14,070/32,794) | 26.9% (8,008/29,817) |
| [Windows Java](windows.md) | 30.3% (9,942/32,794) | 18.5% (5,510/29,817) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.7% (32,028/32,794) / target 85% | 89.9% (26,806/29,817) / target 80% |
| binaryAndLocationCorrectness | 98.0% (25,013/25,534) / target 95% | 90.5% (22,245/24,583) / target 90% |
| fileTransactionsAndValidation | 96.7% (3,471/3,590) / target 95% | 90.5% (2,282/2,522) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `81df929b2c2347b79a5caa0283049fd8655be91b4ce5afe567e2ae0d0080086b`.

## Changed executable Java

Compared with `0966489b1d6e26a7bcb6391adddb694e6d775545`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
