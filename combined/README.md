# Combined Java coverage

Single-run measurement for [bcfab066177afd1eda7098534d027d76aa99a558](https://github.com/zwilcox/GhidraDwarfForge/commit/bcfab066177afd1eda7098534d027d76aa99a558); [CI run 47659223978](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47659223978).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

848 measured JVM sessions; 863 production classes; 269 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.4% (26,846/27,575) | 89.5% (22,760/25,427) |
| [JavaExec](javaexec.md) | 89.2% (24,600/27,575) | 83.7% (21,281/25,427) |
| [Headless Ghidra](headless.md) | 68.7% (18,934/27,575) | 48.1% (12,231/25,427) |
| [Native-Java integration](native-java.md) | 49.0% (13,501/27,575) | 30.1% (7,645/25,427) |
| [Windows Java](windows.md) | 34.6% (9,531/27,575) | 20.6% (5,246/25,427) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.4% (26,846/27,575) / target 85% | 89.5% (22,760/25,427) / target 80% |
| binaryAndLocationCorrectness | 97.7% (20,201/20,687) / target 95% | 90.1% (18,536/20,568) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,137/3,258) / target 95% | 90.2% (1,970/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `a2334aa9057d30332bf2fb7b88abccb4335595bde63286a71ec4a095c64e7ee9`.

## Changed executable Java

Compared with `072c9f2fb5847f61b2b2c551c6a9322d17059c38`: MEASURED.

Lines: 97.7% (1,234/1,263); branches: 89.4% (1,158/1,296).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
