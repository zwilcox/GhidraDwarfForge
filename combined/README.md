# Combined Java coverage

Single-run measurement for [a053a2e670a15eba333ceaaba83ee12e4c4b898a](https://github.com/zwilcox/GhidraDwarfForge/commit/a053a2e670a15eba333ceaaba83ee12e4c4b898a); [CI run 46170025890](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/46170025890).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C/libdwarf, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

1272 measured JVM sessions; 910 production classes; 259 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (29,294/30,118) | 89.3% (23,224/26,017) |
| [JavaExec](javaexec.md) | 82.5% (24,861/30,118) | 79.3% (20,642/26,017) |
| [Headless Ghidra](headless.md) | 61.2% (18,429/30,118) | 46.2% (12,008/26,017) |
| [Native-Java integration](native-java.md) | 58.2% (17,539/30,118) | 37.1% (9,645/26,017) |
| [Windows Java](windows.md) | 19.6% (5,897/30,118) | 11.9% (3,091/26,017) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (29,294/30,118) / target 85% | 89.3% (23,224/26,017) / target 80% |
| binaryAndLocationCorrectness | 97.5% (18,875/19,358) / target 95% | 90.0% (16,923/18,799) / target 90% |
| fileTransactionsAndValidation | 97.6% (6,673/6,836) / target 95% | 90.5% (3,906/4,318) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `0b098bc8c90afdc9b4105b8ff765660f7369edcc317fedf0bdbe3aee975cfa0d`.

## Changed executable Java

Compared with `038e65f6bb4d0e1cda23918b374750469d006c2a`: NOT_APPLICABLE.

Lines: not applicable; branches: not applicable.

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
