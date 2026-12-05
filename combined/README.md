# Combined Java coverage

Single-run measurement for [72919778f32abd19165eb3150a9bc2152e86ed33](https://github.com/zwilcox/GhidraDwarfForge/commit/72919778f32abd19165eb3150a9bc2152e86ed33); [CI run 47538291582](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47538291582).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

828 measured JVM sessions; 821 production classes; 243 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (26,260/26,977) | 89.5% (22,321/24,936) |
| [JavaExec](javaexec.md) | 87.6% (23,644/26,977) | 82.7% (20,619/24,936) |
| [Headless Ghidra](headless.md) | 69.2% (18,660/26,977) | 48.8% (12,164/24,936) |
| [Native-Java integration](native-java.md) | 49.3% (13,298/26,977) | 30.5% (7,600/24,936) |
| [Windows Java](windows.md) | 34.8% (9,387/26,977) | 20.8% (5,199/24,936) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (26,260/26,977) / target 85% | 89.5% (22,321/24,936) / target 80% |
| binaryAndLocationCorrectness | 97.7% (19,565/20,030) / target 95% | 90.1% (18,090/20,069) / target 90% |
| fileTransactionsAndValidation | 96.1% (3,193/3,323) / target 95% | 90.2% (1,984/2,199) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `216a9088cd466f1d6838bc27c3f04cbcfda7878ed2351ca290f5a038f10774d9`.

## Changed executable Java

Compared with `59435e942a10844c319399ad6fbe24f3ec97a494`: MEASURED.

Lines: 99.2% (247/249); branches: 88.4% (221/250).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
