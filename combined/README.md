# Combined Java coverage

Single-run measurement for [7f24d58e32611f1049e0b622a0fedf7e26be68d4](https://github.com/zwilcox/GhidraDwarfForge/commit/7f24d58e32611f1049e0b622a0fedf7e26be68d4); [CI run 49060926819](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49060926819).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

869 measured JVM sessions; 985 production classes; 312 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.5% (29,696/30,451) | 89.8% (24,716/27,524) |
| [JavaExec](javaexec.md) | 89.7% (27,314/30,451) | 84.2% (23,172/27,524) |
| [Headless Ghidra](headless.md) | 68.8% (20,941/30,451) | 48.0% (13,203/27,524) |
| [Native-Java integration](native-java.md) | 45.0% (13,698/30,451) | 28.1% (7,738/27,524) |
| [Windows Java](windows.md) | 31.9% (9,723/30,451) | 19.4% (5,333/27,524) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.5% (29,696/30,451) / target 85% | 89.8% (24,716/27,524) / target 80% |
| binaryAndLocationCorrectness | 97.8% (22,805/23,307) / target 95% | 90.5% (20,343/22,487) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,351/3,478) / target 95% | 90.2% (2,098/2,327) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `3df923be416f518f45c82c4eb4d7c1e1af4136985818c9bf79d6d2219070b789`.

## Changed executable Java

Compared with `cf6ad30276d03b9dc30b3da9cfacbcdec9eb1a08`: MEASURED.

Lines: 98.9% (181/183); branches: 87.0% (140/161).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
