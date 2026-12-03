# Combined Java coverage

Single-run measurement for [dd935e79413288a4dc9c5bf0edc6890953a5d010](https://github.com/zwilcox/GhidraDwarfForge/commit/dd935e79413288a4dc9c5bf0edc6890953a5d010); [CI run 47055688443](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47055688443).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

1331 measured JVM sessions; 910 production classes; 264 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.2% (29,348/30,187) | 89.3% (23,352/26,157) |
| [JavaExec](javaexec.md) | 82.7% (24,962/30,187) | 79.1% (20,685/26,157) |
| [Headless Ghidra](headless.md) | 60.1% (18,129/30,187) | 45.5% (11,896/26,157) |
| [Native-Java integration](native-java.md) | 57.7% (17,429/30,187) | 36.9% (9,641/26,157) |
| [Windows Java](windows.md) | 20.2% (6,108/30,187) | 12.4% (3,255/26,157) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.2% (29,348/30,187) / target 85% | 89.3% (23,352/26,157) / target 80% |
| binaryAndLocationCorrectness | 97.5% (18,550/19,018) / target 95% | 90.1% (16,768/18,616) / target 90% |
| fileTransactionsAndValidation | 97.3% (7,051/7,243) / target 95% | 90.3% (4,189/4,641) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `52c35f2d120d5e3b18f7f312d84016a3480ffdf921e1a080ac0843dbec81c9e2`.

## Changed executable Java

Compared with `4abc0e61194e884a6454684fc2099f23db4d3ae0`: MEASURED.

Lines: 95.2% (497/522); branches: 88.6% (381/430).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
