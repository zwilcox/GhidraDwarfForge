# Combined Java coverage

Single-run measurement for [04520919e1d95553e70b085e738c488c596752d9](https://github.com/zwilcox/GhidraDwarfForge/commit/04520919e1d95553e70b085e738c488c596752d9); [CI run 47619967419](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47619967419).

This unions matching JaCoCo execution probes. It does not add or average percentages. Every production Java class remains in each denominator, including GUI/framework code and classes that were never loaded. Native C, Python, shell and external libraries are outside this Java metric.

The native-java layer includes standalone integration JVMs and measured interactive Linux GUI suites. Per-suite receipts identify the workflows and any uninstrumented child processes.

847 measured JVM sessions; 847 production classes; 253 source files.

| Measurement | Lines | Branches |
| --- | ---: | ---: |
| [Combined Java](combined.md) | 97.4% (26,787/27,509) | 89.5% (22,754/25,421) |
| [JavaExec](javaexec.md) | 89.2% (24,543/27,509) | 83.7% (21,275/25,421) |
| [Headless Ghidra](headless.md) | 68.7% (18,892/27,509) | 48.1% (12,227/25,421) |
| [Native-Java integration](native-java.md) | 48.9% (13,456/27,509) | 30.1% (7,641/25,421) |
| [Windows Java](windows.md) | 34.6% (9,528/27,509) | 20.6% (5,246/25,421) |

## Accepted targets

| Scope | Lines | Branches |
| --- | ---: | ---: |
| Overall | 97.4% (26,787/27,509) / target 85% | 89.5% (22,754/25,421) / target 80% |
| binaryAndLocationCorrectness | 97.7% (20,142/20,621) / target 95% | 90.1% (18,530/20,562) / target 90% |
| fileTransactionsAndValidation | 96.3% (3,137/3,258) / target 95% | 90.2% (1,970/2,185) / target 90% |

**All accepted coverage targets met: yes.**

See [uncovered decisions](uncovered-decisions.json) for source-line gaps grouped by responsibility. A missed outcome alone does not prove a missing test or assertion. JaCoCo branch counters exclude exception handling; failure, cancellation and recovery assertions require separate review.

Headless execution does not establish interactive GUI behavior. Independent validators, debugger assertions, unchanged inputs, deterministic output and actual host/GUI checks remain required.

Intentional forced-halt tests and uninstrumented nested JVMs may have behavioral evidence without measured probes. The retained origins in summary.json disclose forced-halt controls; these are not counted as covered executions.

The existing JavaExec badge retains its original scope. Reports on the publication branch are written only after the protected main validation gate; PR artifacts remain provisional.

Production JAR SHA-256: `88d14fdceae2717e53df4fcf52fe51c58bc23ebd0b3918236d72254f8970d8d9`.

## Changed executable Java

Compared with `a5d09e81ce0d5368b2ff7706f89f5b42294a8511`: MEASURED.

Lines: 97.1% (1,783/1,836); branches: 89.1% (1,355/1,521).

Targets: 90% lines, 85% branches minimum, 90% branches preferred. No executable changes are reported as not applicable, never as 100%.
