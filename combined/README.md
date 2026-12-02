# Combined Java coverage

Single-run measurement for [4abc0e61194e884a6454684fc2099f23db4d3ae0](https://github.com/zwilcox/GhidraDwarfForge/commit/4abc0e61194e884a6454684fc2099f23db4d3ae0); [CI run 46821033966](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/46821033966).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

1251 measured JVM sessions; 898 production classes; 257 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.3% (28,901/29,715) | 89.3% (23,010/25,769) |
| [JavaExec](javaexec.md) | 83.3% (24,765/29,715) | 79.7% (20,541/25,769) |
| [Headless Ghidra](headless.md) | 61.0% (18,129/29,715) | 46.2% (11,896/25,769) |
| [Native-Java integration](native-java.md) | 57.9% (17,199/29,715) | 36.8% (9,473/25,769) |
| [Windows Java](windows.md) | 19.6% (5,831/29,715) | 11.8% (3,045/25,769) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.3% (28,901/29,715) / target 85% | 89.3% (23,010/25,769) / target 80% |
| binaryAndLocationCorrectness | 97.5% (18,550/19,018) / target 95% | 90.1% (16,770/18,618) / target 90% |
| fileTransactionsAndValidation | 97.5% (6,604/6,771) / target 95% | 90.4% (3,845/4,251) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `986441555d746e00a843aeacb5c2153f1a02bcd55bd4050cfab3a40c48b458a2`.

## Changed executable Java

Compared with `4821d657507e48d5b6165b7bcc6c618d548cb329`: MEASURED.

Lines: 100.0% (22/22); branches: 92.9% (13/14).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
