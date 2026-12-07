# Combined Java coverage

Single-run measurement for [05aac215088e093cb20b4e1565247f00d399aa36](https://github.com/zwilcox/GhidraDwarfForge/commit/05aac215088e093cb20b4e1565247f00d399aa36); [CI run 47806148608](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47806148608).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

842 measured JVM sessions; 890 production classes; 284 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.4% (27,399/28,128) | 89.6% (23,024/25,699) |
| [JavaExec](javaexec.md) | 89.4% (25,153/28,128) | 83.8% (21,545/25,699) |
| [Headless Ghidra](headless.md) | 67.3% (18,934/28,128) | 47.6% (12,231/25,699) |
| [Native-Java integration](native-java.md) | 48.0% (13,501/28,128) | 29.7% (7,645/25,699) |
| [Windows Java](windows.md) | 33.9% (9,531/28,128) | 20.4% (5,246/25,699) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.4% (27,399/28,128) / target 85% | 89.6% (23,024/25,699) / target 80% |
| binaryAndLocationCorrectness | 97.7% (20,754/21,240) / target 95% | 90.2% (18,800/20,840) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,137/3,258) / target 95% | 90.2% (1,970/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `96bae1ae37cb55e3c541394d7a803b0750c6d2510e88b94af02c93c01cff657b`.

## Changed executable Java

Compared with `35a2ee4cdf17417cff2bdf0a57e8619c86a45b76`: MEASURED.

Lines: 99.4% (358/360); branches: 95.4% (166/174).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
