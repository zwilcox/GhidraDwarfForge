# Combined Java coverage

Single-run measurement for [21200be1da410e0ac34dd044a1c490cc92de38e3](https://github.com/zwilcox/GhidraDwarfForge/commit/21200be1da410e0ac34dd044a1c490cc92de38e3); [CI run 50518358772](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/50518358772).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

900 measured JVM sessions; 1057 production classes; 336 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.6% (31,983/32,768) | 89.8% (26,681/29,696) |
| [JavaExec](javaexec.md) | 90.0% (29,478/32,768) | 84.2% (25,001/29,696) |
| [Headless Ghidra](headless.md) | 71.6% (23,450/32,768) | 50.8% (15,090/29,696) |
| [Native-Java integration](native-java.md) | 42.7% (13,992/32,768) | 26.9% (7,975/29,696) |
| [Windows Java](windows.md) | 30.3% (9,920/32,768) | 18.5% (5,487/29,696) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.6% (31,983/32,768) / target 85% | 89.8% (26,681/29,696) / target 80% |
| binaryAndLocationCorrectness | 97.9% (24,873/25,406) / target 95% | 90.4% (22,133/24,470) / target 90% |
| fileTransactionsAndValidation | 96.6% (3,570/3,696) / target 95% | 90.3% (2,272/2,516) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `62ee1e846e8097a9c8767e08c0696d28cd334ec85546267c06b049907ec33682`.

## Changed executable Java

Compared with `796b3e231d95b84cb63c6ceb7599a26bc757e6c4`: MEASURED.

Lines: 100.0% (24/24); branches: 95.0% (19/20).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
