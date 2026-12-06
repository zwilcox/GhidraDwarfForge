# Combined Java coverage

Single-run measurement for [a5d09e81ce0d5368b2ff7706f89f5b42294a8511](https://github.com/zwilcox/GhidraDwarfForge/commit/a5d09e81ce0d5368b2ff7706f89f5b42294a8511); [CI run 47585711911](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47585711911).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

829 measured JVM sessions; 824 production classes; 244 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (26,369/27,093) | 89.5% (22,389/25,011) |
| [JavaExec](javaexec.md) | 87.7% (23,750/27,093) | 82.7% (20,685/25,011) |
| [Headless Ghidra](headless.md) | 69.2% (18,737/27,093) | 48.8% (12,194/25,011) |
| [Native-Java integration](native-java.md) | 49.1% (13,300/27,093) | 30.4% (7,601/25,011) |
| [Windows Java](windows.md) | 34.7% (9,389/27,093) | 20.8% (5,200/25,011) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (26,369/27,093) / target 85% | 89.5% (22,389/25,011) / target 80% |
| binaryAndLocationCorrectness | 97.7% (19,671/20,143) / target 95% | 90.1% (18,156/20,142) / target 90% |
| fileTransactionsAndValidation | 96.1% (3,196/3,326) / target 95% | 90.2% (1,986/2,201) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `110b36de5aaf9be9c7172019171696d6aaa921713bfd1e442beae32dee8481bf`.

## Changed executable Java

Compared with `d537777fd1ff40c0db51d2fa242c0fb10eadab4b`: MEASURED.

Lines: 92.8% (103/111); branches: 87.2% (68/78).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
