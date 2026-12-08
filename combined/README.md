# Combined Java coverage

Single-run measurement for [7478da8bdbd9eb6511bc31ecb07b4ad44f321808](https://github.com/zwilcox/GhidraDwarfForge/commit/7478da8bdbd9eb6511bc31ecb07b4ad44f321808); [CI run 47991262275](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47991262275).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

868 measured JVM sessions; 976 production classes; 310 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.5% (29,360/30,116) | 89.8% (24,450/27,236) |
| [JavaExec](javaexec.md) | 89.6% (26,978/30,116) | 84.1% (22,907/27,236) |
| [Headless Ghidra](headless.md) | 68.0% (20,489/30,116) | 47.6% (12,954/27,236) |
| [Native-Java integration](native-java.md) | 45.5% (13,696/30,116) | 28.4% (7,738/27,236) |
| [Windows Java](windows.md) | 32.3% (9,722/30,116) | 19.6% (5,332/27,236) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.5% (29,360/30,116) / target 85% | 89.8% (24,450/27,236) / target 80% |
| binaryAndLocationCorrectness | 97.8% (22,483/22,986) / target 95% | 90.5% (20,089/22,210) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,337/3,464) / target 95% | 90.1% (2,086/2,316) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `9195e60aa1af4bea169a64890ed4a435ef670f332e0a12ab6bb3795f06cec192`.

## Changed executable Java

Compared with `b78b1329a491c05c0513edf16b189749b6ea1163`: MEASURED.

Lines: 100.0% (262/262); branches: 94.6% (157/166).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
