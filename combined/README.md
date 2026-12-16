# Combined Java coverage

Single-run measurement for [83ebf4de1f2185a91f04f9731b1c80461c7966c4](https://github.com/zwilcox/GhidraDwarfForge/commit/83ebf4de1f2185a91f04f9731b1c80461c7966c4); [CI run 49858945590](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/49858945590).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

898 measured JVM sessions; 1046 production classes; 333 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,651/32,439) | 89.8% (26,390/29,395) |
| [JavaExec](javaexec.md) | 89.8% (29,122/32,439) | 84.0% (24,701/29,395) |
| [Headless Ghidra](headless.md) | 71.5% (23,196/32,439) | 50.7% (14,912/29,395) |
| [Native-Java integration](native-java.md) | 42.4% (13,741/32,439) | 26.4% (7,746/29,395) |
| [Windows Java](windows.md) | 30.1% (9,755/32,439) | 18.2% (5,338/29,395) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,651/32,439) / target 85% | 89.8% (26,390/29,395) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,656/25,191) / target 95% | 90.4% (21,951/24,286) / target 90% |
| fileTransactionsAndValidation | 96.5% (3,455/3,582) / target 95% | 90.2% (2,164/2,399) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `6fc9d1ac47fdc92200ab1a95b8aff6ecc57176356edae9977546b717b7030e1c`.

## Changed executable Java

Compared with `c3f310c610dffde63f04dc704bb875769b3a6afa`: MEASURED.

Lines: 100.0% (61/61); branches: 100.0% (46/46).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
