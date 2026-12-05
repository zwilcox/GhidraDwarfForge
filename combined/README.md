# Combined Java coverage

Single-run measurement for [91eebb93bd66610a577c33eb488e07aec36e8431](https://github.com/zwilcox/GhidraDwarfForge/commit/91eebb93bd66610a577c33eb488e07aec36e8431); [CI run 47464926500](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47464926500).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

828 measured JVM sessions; 815 production classes; 240 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (26,227/26,944) | 89.5% (22,344/24,972) |
| [JavaExec](javaexec.md) | 87.6% (23,613/26,944) | 82.7% (20,643/24,972) |
| [Headless Ghidra](headless.md) | 69.1% (18,621/26,944) | 48.8% (12,175/24,972) |
| [Native-Java integration](native-java.md) | 49.3% (13,281/26,944) | 30.4% (7,590/24,972) |
| [Windows Java](windows.md) | 34.8% (9,378/26,944) | 20.8% (5,193/24,972) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (26,227/26,944) / target 85% | 89.5% (22,344/24,972) / target 80% |
| binaryAndLocationCorrectness | 97.7% (19,542/20,007) / target 95% | 90.1% (18,104/20,095) / target 90% |
| fileTransactionsAndValidation | 96.1% (3,176/3,306) / target 95% | 90.4% (1,976/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `ed5a70652d7d595b67517bb6fbf3b17c1fc9d9255c1d48082fbd5505b63d23f8`.

## Changed executable Java

Compared with `dffa68235853af07bee186b6ec280c7b273f47ee`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
