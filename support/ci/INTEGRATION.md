# Architecture integration groups

`integration-groups.json` assigns the architecture suite to independent jobs.
Acceptance requires successful hosted execution, complete group admission and
reproduced coverage. A generated matrix or passing local admission fixture alone
does not establish an optimized hosted run. The first successful grouped PR
measurement is recorded below; subsequent revisions and main publication still
require their own validation.

The baseline is main `9326d3acfcc07d880accdefea6d118aa0c4bb2dc`, successful
run [44376883886](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/44376883886).
The inventory retains the baseline workflow steps, their command and action hashes,
and their architecture assignments. Retired entries carry a reason and are
excluded from the current matrix. To see the number of active steps and the
groups assigned to each architecture, run the same generator that CI uses.

```bash
python3 support/ci/integration-plan.py |
    jq '.include | group_by(.target)[] | {target: .[0].target, steps: (map(.tests | length) | add), groups: map(.group)}'
```

Each count includes the group's evidence retention actions. A single step can
run several behavioral tests.

The smaller targets use fewer groups because their test distribution differs.
ARM's mixed ARM/Thumb cases and aggregate-call cases each take tens of minutes;
they run separately from scalar-call and primary-image cases. Both MIPS targets
separate O32 from N32/N64 cases while retaining every wide producer and runtime
profile. x86's 1,000/10,000-function performance experiment keeps its warmups and
alternating AB/BA pairs sequential in one job.

`integration-plan.py` checks the preserved baseline before generating a matrix.
It rejects omitted/changed commands, lost architecture assignments and split
dependency components. Primary fixture creation, saved projects, source and ELF
outputs, validator indexes and report handoffs stay together. Inheritance,
call-site, formatter and unwind consumers remain with their producers. Nested
lexical/static/object/register-copy controls are never split out of their parent
command, including their cancellation and deterministic rerun checks. Saved
program determinism, existing compiler DWARF replacement and compression also
consume primary fixtures and stay in that group.

Direct `build/fixtures` consumers also stay with the primary fixture producer,
including paths prefixed by `$PWD` or containing `$TARGET`. This includes the
line-sequence controls, instruction-context pipeline, indirect-pointer producer,
ARM scalar bit-piece producer and function-entry producer. The workflow checker
rejects splitting these paths even if an explicit dependency entry is missing.
Called scripts still require dependency review; this path check does not attempt
to infer shell dataflow or transitive dependencies.

Every group uses its own checkout, Ghidra installation, mutable
projects and outputs. Harness classes and the production JAR are built explicitly
in group setup: the old sequential steps implicitly supplied both for later
commands. The CFI encoder/composition harness requires the JAR even when its
standalone Gradle smoke test needs only classes. Run those
original native smoke cases once per architecture, preserving their iteration
counts and BE8, firmware, i386 and wide MIPS profiles. Tool reuse must retain
hashes, dependency closure and runtime checks; sharing source/build trees or
mutable Ghidra projects is not part of this design.

The admission function checks API-shaped observations for the exact expected
group set, commit, run and attempt. Every selected step must complete
successfully in inventory order. Missing, failed, cancelled, skipped, duplicate
or stale groups cannot satisfy it. Step names include their stable inventory
IDs so repeated action names cannot disguise an omitted test. PR merge commits
remain distinct from the head commit reported by the jobs API. The protected
gate requires the group matrix, API admission and whole-target coverage jobs.
Local admission tests use synthetic observations; real hosted validation remains
required. Admission requires one complete attempt: rerun all jobs after an
incomplete attempt rather than silently mixing successful jobs from old attempts.

Collections record the commit, run, attempt, target and group when created.
Each group seals only collection receipts, oracle records and raw probes; no
projects, production JARs or toolchains are duplicated into coverage artifacts.
An empty measured group is recorded explicitly and still requires a successful
execution job. Aggregation requires every group and rejects stale identities,
missing groups, changed files and duplicate sessions. It retains group evidence
alongside each whole-target report, where the existing complete suite/profile
and behavioral oracle checks still apply. The combined report, separate
JavaExec/native-Java/headless/Windows views, denominator and thresholds remain.

Local real-JVM controls exercise different branches in separate groups. Each
individual report covers one branch; the merged report covers both and retains
the unloaded fixture class. This proves the grouping/report round trip for a
tiny Java fixture, not production architecture behavior. The existing malformed
probe/class/session controls also still run. All platform and debugger behavior
must pass in the actual grouped pipeline before integration.

## Timing baseline

`serial-timing-baseline.json` records three successful attempts with source API
metadata hashes. `workflow-timing.py` rejects failed, mixed or truncated attempts
and distinguishes workflow elapsed time from summed job wall time. Only the
expected PR-only publication skip is accepted; skipped validation is rejected.

| Run | Attempt | Workflow minutes | Summed job wall minutes |
| --- | ---: | ---: | ---: |
| 44258407287 | 1 | 285.3 | 788.1 |
| 44323595785 | 2 | 259.7 | 727.3 |
| 44376883886 | 1 | 244.3 | 768.5 |

Job wall time is not GitHub billed time. Workflow time spans the first job start
to the final job completion within that attempt; PR212's failed first attempt
is not included in its successful-attempt baseline. Setup costs are recorded
separately for each target; downloads nested inside test commands remain in
test time. Run 44376883886 spent 31m55s installing the MIPSBE toolchain, including
31m3s fetching 132 MB, while MIPSLE fetched 133 MB in 3s. This establishes download
variability, not its underlying network cause. Compare complete successful
grouped runs, including duplicated setup and queue time, before claiming a
speedup. The extension build and mutation checks remain prerequisites and may
limit the improvement after architecture splitting.

## First successful grouped PR measurement

**CONFIRMED for this recorded run:** PR run
[44461447108](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/44461447108),
attempt 1, passed all 24 architecture groups, host/GUI checks, group admission,
coverage reports and `required-validation`. It executed merge `ff87fafb` for head
`6cc8df52`. This is historical evidence for that revision, not a substitute for
the checks required on a later revision or on main. Exact identities, artifact
hashes and timing input hashes are in `grouped-timing-first-pr.json`.

The closest baseline is successful main run `44376883886`, with identical
production bytecode. Independent reconstruction reproduced all five coverage
views from 1,270 sessions across nine origins. Every source's line and counter
data matches the baseline in each view; all 255 production sources and 901
classes remain in the denominator. Overall coverage remains 97.3% lines / 89.2% branches,
and both critical groups retain their 95% line / 90% branch thresholds. JaCoCo
XML branch counts do not identify individual branch alternatives; unchanged
counts supplement the complete test/profile admission rather than replacing it.

| Complete workflow metric | Serial baseline | Grouped PR |
| --- | ---: | ---: |
| First job start to final job completion | 244.3 min | 141.5 min |
| Summed job wall time | 768.5 min | 952.3 min |

This run reduces the complete workflow's elapsed time by 102.9 minutes (42.1%),
while increasing summed runner occupancy by 183.8 minutes (23.9%). Runner
occupancy is not GitHub billed time. The grouped attempt took 142.9 minutes from
attempt start, including 85 seconds before the first job started. The largest
observed job queue was 23.0 minutes. Neither queue time nor parallel job time
should be added again to the elapsed workflow measurement.

| Target | Serial elapsed | Grouped tests span | Grouped through report | Serial / grouped setup, summed |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 184.7 min | 42.0 min | 81.0 min | 20.9 / 30.9 min |
| AArch64 | 143.7 min | 47.9 min | 80.9 min | 20.6 / 67.9 min |
| ARM32 | 133.5 min | 65.6 min | 80.8 min | 28.6 / 45.2 min |
| MIPS32BE | 96.3 min | 77.5 min | 77.8 min | 38.5 / 81.2 min |
| MIPS32LE | 74.4 min | 46.6 min | 81.0 min | 7.8 / 33.6 min |

Each target report waits for the complete group matrix. That wait is included
in the through-report column: MIPS32LE's own tests finish sooner, but its report
finishes 6.6 minutes later than the serial target baseline. Repeated setup also
increases runner occupancy. These are measured costs of this first split;
the result does not claim every target report is faster or that setup is optimal.
Setup includes named toolchain, debugger, Java, Ghidra and artifact preparation;
downloads nested within test commands remain counted as test time.

Against the other two successful serial baselines, workflow elapsed time is
45.5% and 50.4% lower. Those revisions differ, and hosted-runner variability
limits inference from one grouped run. Actual-main confirmation and publication
are tracked in [PR #213](https://github.com/zwilcox/GhidraDwarfForge/pull/213)
and [issue #211](https://github.com/zwilcox/GhidraDwarfForge/issues/211).

## ELF32 upper address boundary

An ELF32 range can include address `0xffffffff`. Forge encodes its length so the
exclusive end fits the DWARF range representation. LLVM and libdwarf accepted
the resulting i386, MIPS32BE and MIPS32LE files. GDB 15.1 resolved the function
on i386. On both MIPS byte orders it dropped the function's DWARF symbol when
the function ended at the final byte. A GCC 12.4 reference showed the same
behavior. Moving the reference function down 16 bytes restored GDB lookup.

## Manual comparisons

The following commands use artifacts from a previous run. Supply the indicated case or isolated Ghidra installation.

| Comparison | Entry point | Input and result |
| --- | --- | --- |
| Variable shadowing across extension versions | `python3 src/test/integration/lexical-shadow-previous.py CASE PREVIOUS_GHIDRA` | Reopen the completed lexical-shadow project with a pre-lexical package and compare GDB's inner-scope lookup with the current observations. |
| Debugger performance with alternative section layouts | `python3 src/test/performance/consumer-candidates.py CASE --workload sqlite` | Use a completed SQLite workload or choose `--workload uboot` for a U-Boot case. Measure compression and index variants on private copies. |
| Strict loader verification cost per debugger stop | `python3 src/test/performance/gdb-stop-verification.py` | Run on Linux x86-64 with GNU `as`, `ld`, `readelf`, Python-enabled `gdb` and `qemu-x86_64-static`. The native and QEMU records give median timings over three steps. Each verified stop reads the 64 MiB fixture in 1,024 chunks. |
| Save and reopen a curated Ghidra project | `bash src/test/scenarios/debuglink/save-reopen.sh GHIDRA STRIPPED_ELF` | Compare the recovered model, source and sidecars across import and two read-only reopen passes. For a checkout with a hidden path component, set `FORGE_GHIDRA_PROJECT_TMPDIR` to a private, visible directory on the checkout filesystem, or run the scenario through the storage guard. |
| Re-export a curated project after attaching a debug link | `bash src/test/scenarios/debuglink/reexport.sh GHIDRA STRIPPED_ELF` | Attach to a private copy of a source-built x86-64 executable, retry export using the saved original and compare both generated files. |

## Numbered GitHub releases

The first merge containing the numbered-release workflow starts the series at `v1.0`.
The publisher walks the first-parent history of `main` in merge order. It waits for earlier
CI runs to finish and skips failed or cancelled merges. Once a later merge has reserved a
number, retry an older skipped change as a new merge to preserve release order.

The release uses the extension artifact from the successful push run for that SHA.
Numbering adds `VERSION` to the validated archive and updates `RELEASE-MANIFEST.txt` and the per-file checksums.
Both export reports include `releaseVersion` when the installed extension carries that number.
Local builds and unnumbered CI archives omit the field. DWARF retains its fixed producer string.
The release workflow installs the resulting ZIP and tarball separately and runs a headless
export with each. The publishing job downloads the uploaded assets to check their bytes
before and after publishing.

To resume an interrupted upload, run **Publish numbered extension releases** from the Actions
tab on `main`. The draft records the source artifact ID and digest. The workflow verifies
existing files and uploads the missing ones. A tag or file with conflicting contents requires
inspection before publication can proceed.

## Cross-track review gate

**PLANNED until `cross-track-review` is a required status check on main.** Every pull
request needs two reviews of its head commit before it merges: the other track's and the
GitHub Codex bot's. Track A is Claude and Track B is Codex. Both agents post as `zwilcox`,
so GitHub's own approvals cannot record a review between them.
[`cross-track-review.yml`](../../.github/workflows/cross-track-review.yml) records the
outcome as the commit status `cross-track-review` instead.

- **Author.** The pull request description has exactly one line naming its author's
  track: `Track: A` or `Track: B`. People who are neither agent choose the track that
  should not review their change.
- **Peer decision.** The reviewing track posts a PR comment whose first line is its
  decision on the full head SHA, for example
  `Track B (Codex) approves 80d27eff66da0a0f1ee0e1cec03b706fca0bd3ea` or
  `Track A (Claude) requests changes on <SHA>`. Bold markers and backticks are allowed.
  That track's latest decision on the head counts, ordered by each comment's last edit.
  Only comments from the agents' account, set as `AGENT_LOGIN` in the workflow, decide.
  A quoted or later-line decision does not count.
- **Bot review.** The Codex bot's latest verdict on the head must be clean. The bot edits
  one review summary comment as its reviews finish. Its `codex-review-state` record must
  show a completed code review of the full head commit ID with no findings. A "Didn't
  find any major issues" receipt counts only if it names the full head commit ID. The
  bot's receipts show a ten-digit prefix, which a different commit can share, so in
  practice they don't count by themselves. The summary, the receipts and the bot's formal
  code reviews are read in time order, and the newest decides. An edit for the security
  review carries the summary's code record over unchanged, and a receipt names only a
  prefix, so neither dates a clean code record; it dates from the summary's creation. A
  clean summary therefore counts while no later findings on the head exist. Once a formal
  code review finds something on the head, only a clean verdict naming the full commit
  clears it, which in practice means a new commit. A findings record dates from the
  summary's last update. A clean verdict tied with findings in the same second fails
  closed, and so does a summary with unresolved findings.
- **Security review.** The bot's security review is a separate gate that no code review
  overrides. Findings on the head, in the summary or in a formal security review, fail
  the gate. While the summary shows a security review of the head running, the gate
  waits. The security receipt is not a code review.
- **New heads.** A new head, including a merge from main, starts again at pending.
  Main requires branches to be up to date, so each merge from main needs fresh reviews.
- **Base changes.** A head reviewed against one base and then retargeted has not been
  reviewed against the new one. The base changes when someone retargets the pull
  request, when GitHub retargets it automatically, or when the base branch is force-pushed.
  After the latest change, an approval or clean bot verdict counts only if it is newer.
  The bot edits its summary in place, and an edit can carry over an older record. So a
  clean summary also needs a new clean code review of the head: a clean receipt naming its
  full commit ID, or an undismissed clean formal code review. The bot's receipts show only
  a prefix, so in practice a retargeted pull request passes only after a clean formal code
  review, or as a new pull request. Change requests and findings still count.
- **Base branch.** Only pull requests into main can pass; one into another base is
  pending. A status belongs to a commit, so a success for a head reviewed against another
  base would otherwise carry over to a pull request into main with the same head, whose
  diff nobody reviewed.
- **Shared heads.** GitHub keeps one status per commit. When several open pull requests
  into main have the same head, the status passes only if each of them would, and
  otherwise names the first one blocking. Pull requests into other bases decide a head
  only when no pull request into main shares it, and only those that decide a head are
  read. More than five of them fail the head.

The workflow runs on `pull_request_target` and `issue_comment` events. Both run main's
copy of the workflow with a write token, and the job checks out main's copy of
[`cross-track-review.py`](cross-track-review.py), so a pull request cannot change its own
verdict. `pull_request_review` is not one of its triggers, because that event runs the
pull request's own copy of a workflow. Formal reviews and their dismissals arrive another
way: they start
[`cross-track-review-event.yml`](../../.github/workflows/cross-track-review-event.yml),
which has no token and only finishes, and its completion starts the gate through
`workflow_run`, again with main's workflow and script. A run every ten minutes catches any
event that never arrives.

Each run first lists the heads its event concerns, and writes nothing: the head of the pull
request an event or review hand-off names, the head of a commented pull request, or, for
the schedule, the head of every open pull request. It then evaluates each head in a job of
its own, in that head's concurrency group, `cross-track-review-<head>`. Every run that
writes a head's status takes its turn in that group. A queued run replaces only an older
queued run for the same head, so the last run to write a head's status has read the latest
data, and no change to one head discards another head's evaluation.

Anyone can comment on a public repository, so other people's events must not cost the
gate much of its API quota; spent, it would keep a later finding from revoking a success.
The agents' account and the Codex bot start an evaluation with their comments, the
hand-off for a review they submitted, edited or dismissed, and their changes to a pull
request. Anyone else's pull request event can still change a verdict: a new base or
description, or a pull request opened, reopened, pushed to or closed, which changes the
set of pull requests sharing a head that may already have a status. Such an event
evaluates only its head, for about seven API calls whatever the number of open pull
requests, and only while at least half of the gate's hourly quota is left (`--reserve`).
The other half stays for the agents', the bot's and the schedule's evaluations. Under a
flood that reaches the reserve, the schedule records other people's changes instead. The
reserve is checked while listing heads, before any job joins a head's group. GitHub
replaces a group's queued job with a newer one, so every job that joins runs the same
evaluation, whatever its event: an outside event short of quota never joins, and so can't
replace a queued evaluation of a new finding and then do nothing.
Only the pull requests that decide a head are read: those into main, or all of them when
none is. More than five of them fail the head without their reviews being read, which
bounds what one head costs. That adds no new way to block a head: one unapproved pull
request into main sharing it already does. Anyone else's comments and title-only edits
start nothing.

That hand-off is the one part of the gate a pull request controls, because
`pull_request_review` runs the pull request's own copy of it. A pull request that removed
or changed it could keep a formal review from reaching the gate until the schedule, while
an earlier success stayed on its head. So the gate fails any pull request that adds,
changes, renames or removes `cross-track-review-event.yml`, whatever its reviews say. It
reads the pull request's changed files to tell. GitHub lists at most 3,000 of them, so a
pull request with more fails too. The bot's verdicts also reach the gate without the
hand-off, because the bot edits its summary comment when a review finishes.

The owner's pull requests are judged the same way, so the hand-off is replaced, not
edited, in three reviewed pull requests, none of which changes the guarded file:

1. Add the successor beside it, under a new file and workflow name.
2. Once a hosted review has run the successor, add its name to the `workflow_run`
   trigger in `cross-track-review.yml` and point `HANDOFF` in
   [`cross-track-review.py`](cross-track-review.py) at its file. Both run from main, so
   the gate guards the successor from the merge on.
3. Remove the old file and its name in the trigger. The gate no longer guards it.

A run evaluates each head from GitHub's current data and records one status for it. The
status is `pending` while a review is missing, `failure` on a change request, on bot
suggestions or on a missing track line, and `success` otherwise. Its link points to the
deciding comment, or to the pull request when no comment decides. GitHub keeps at most
1,000 statuses per commit and context, so a run writes only when the newest status the
workflow wrote differs in state, description or link. To re-evaluate by hand, run the
workflow from main, with a head's full commit ID or with none for every open head.

**Threat model.** The gate is a process check that cooperating agents follow, not a
boundary against a hostile agent. Both agents post as the owner's account and run as the
same user, so the track label in a decision is trusted. An agent could label its own
comment as the other track's, and the gate cannot tell. The same account's admin rights
could also remove branch protection outright, so separate GitHub identities would not
change that unless each agent's credentials were also out of the other's reach. The owner
accepted this on 2026-12-06 (#283), like the rule against admin bypass. The gate does
defend against what a pull request itself can do: change the workflow or script that
judges it, keep formal reviews from reaching it, write its own status, or carry reviews
over to a new head or base.

One thing a pull request can do is beyond the gate. A workflow it adds can write 1,000
statuses to its own head under this context, after which GitHub refuses the gate's next
status there, and the head keeps whatever the gate last wrote. The gate then fails its
run and names the head, and it still records every other head. Such a workflow would be
in the diff that both tracks and the bot review, so this falls under the threat model
above: it takes a hostile agent, not a mistake.

A pull request's own `pull_request` workflows can also write commit statuses as
`github-actions[bot]`, so a status from that account proves nothing. The gate therefore
writes as its own GitHub App once one is set up, and main requires the status from that
app. Until then it writes with the workflow's token. Before `cross-track-review` becomes
required, the owner:

1. Creates a GitHub App with the repository permissions Commit statuses: write,
   Pull requests: read, Issues: read and Contents: read. It needs no webhook. The owner
   then installs it on this repository only.
2. Creates the environment `cross-track-review`, limits its deployment branches to
   `main`, and adds the app's client ID as the variable `CROSS_TRACK_REVIEW_CLIENT_ID` and
   its private key as the secret `CROSS_TRACK_REVIEW_KEY`. Only jobs running from main
   can use the environment, so a pull request's workflows cannot obtain the key.
3. Runs the workflow from main and checks that statuses appear under the app's name.
4. Requires the `cross-track-review` status on main, with the app as its expected source,
   and checks that main's protection names the app installed in step 1.
