# Combined Java coverage

Single-run measurement for [dca9def92d43adaf45e82c84c57c1f42ee0baaeb](https://github.com/zwilcox/GhidraDwarfForge/commit/dca9def92d43adaf45e82c84c57c1f42ee0baaeb); [CI run 49078495216](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49078495216).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

869 measured JVM sessions; 994 production classes; 312 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.5% (29,907/30,664) | 89.8% (24,852/27,675) |
| [JavaExec](javaexec.md) | 89.8% (27,525/30,664) | 84.2% (23,308/27,675) |
| [Headless Ghidra](headless.md) | 68.4% (20,972/30,664) | 47.8% (13,219/27,675) |
| [Native-Java integration](native-java.md) | 44.7% (13,698/30,664) | 28.0% (7,738/27,675) |
| [Windows Java](windows.md) | 31.7% (9,723/30,664) | 19.3% (5,333/27,675) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.5% (29,907/30,664) / target 85% | 89.8% (24,852/27,675) / target 80% |
| binaryAndLocationCorrectness | 97.9% (23,016/23,520) / target 95% | 90.5% (20,479/22,638) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,351/3,478) / target 95% | 90.2% (2,098/2,327) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `633766553dcc113c03a02e7055cd51e034c4d3f2aeae310388fdb2ac3c79b87f`.

## Changed executable Java

Compared with `7f24d58e32611f1049e0b622a0fedf7e26be68d4`: MEASURED.

Lines: 99.2% (235/237); branches: 91.1% (154/169).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
