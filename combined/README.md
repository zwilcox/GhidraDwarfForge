# Combined Java coverage

Single-run measurement for [54b59a282ee689e7514d8f62ef2a19cf6e18a8e2](https://github.com/zwilcox/GhidraDwarfForge/commit/54b59a282ee689e7514d8f62ef2a19cf6e18a8e2); [CI run 46212302484](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/46212302484).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

1251 measured JVM sessions; 898 production classes; 257 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (28,893/29,708) | 89.2% (23,017/25,793) |
| [JavaExec](javaexec.md) | 83.3% (24,744/29,708) | 79.6% (20,534/25,793) |
| [Headless Ghidra](headless.md) | 61.0% (18,134/29,708) | 46.2% (11,909/25,793) |
| [Native-Java integration](native-java.md) | 57.9% (17,201/29,708) | 36.8% (9,495/25,793) |
| [Windows Java](windows.md) | 19.6% (5,821/29,708) | 11.8% (3,044/25,793) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (28,893/29,708) / target 85% | 89.2% (23,017/25,793) / target 80% |
| binaryAndLocationCorrectness | 97.5% (18,550/19,024) / target 95% | 90.0% (16,777/18,638) / target 90% |
| fileTransactionsAndValidation | 97.6% (6,598/6,761) / target 95% | 90.4% (3,845/4,255) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `94262d32af636cd337ea96a3ffce96acf64d12061f314bd3d006bc3f77da003a`.

## Changed executable Java

Compared with `a053a2e670a15eba333ceaaba83ee12e4c4b898a`: MEASURED.

Lines: 98.6% (621/630); branches: 96.8% (393/406).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
