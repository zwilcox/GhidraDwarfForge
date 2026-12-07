#!/usr/bin/env python3
"""Record whether a pull request's head commit has the reviews main requires.

Main requires the commit status `cross-track-review`. Each pull request names the
track that wrote it with a line `Track: A` or `Track: B` in its description. Track A
is Claude and Track B is Codex. The status passes only when the head commit has both
of the following:

- The other track's approval. This is a PR comment whose first line reads
  `Track B (Codex) approves <full head SHA>`, or `Track A (Claude) approves <SHA>` for
  a Track B pull request. A later `requests changes on <SHA>` from that track for the
  same commit withdraws it.
- A clean review from the GitHub Codex bot. The bot's review summary comment, which it
  edits as reviews finish, must record a completed code review of the full head commit ID
  with no findings. A receipt reading "Didn't find any major issues" counts only when it
  names the full head commit ID; the bot's receipts name only a prefix, and another commit
  can share a prefix. A later code-review verdict with findings on the same commit fails
  the gate.
- No open security review of the head. The bot's security review is a separate gate
  that no code review overrides: findings on the head fail, whether in the summary or a
  formal security review, and the gate waits while the summary shows one running.

A pull request that adds, changes, renames or removes the review hand-off,
.github/workflows/cross-track-review-event.yml, fails whatever its reviews say. Formal
reviews reach the gate only through that workflow, and pull_request_review runs the pull
request's own copy of it. Such a pull request could stop a later formal review from
reaching the gate until the schedule. A pull request with more files than GitHub lists
fails too, since the hand-off could be among the rest. To replace the hand-off, pull
requests add a successor beside it, move HANDOFF and the gate's trigger to it, and then
remove the old one; support/ci/INTEGRATION.md gives the steps.

A run evaluates the open pull requests with one head commit, given by --head, from
GitHub's current data, and records that head's status. The workflow first lists the heads
an event concerns (--list-heads), writing nothing, and then evaluates each in that head's
own concurrency group, so the runs that write one head's status take turns and the last
to write read the latest data. Without --head, a run evaluates every open pull request,
for a local check. Only the pull requests that decide a head are read: those into main,
or all of them when none is. When more than SHARED_LIMIT of them share the head, it fails
without their reviews being read, which bounds what one head costs. With --reserve, a run
evaluates or lists nothing once the token has less than that share of its hourly API
quota left. The workflow passes it when listing the heads for other people's events, so
they can't spend the share that the agents' and the bot's events need. It decides before
any job joins a head's group: GitHub replaces a group's queued job with a newer one, so
every job that joins evaluates the head, and none can stand in for a queued evaluation
and then do nothing.

Only pull requests into main can pass. A status belongs to a commit, not a pull request, so
a success for a head reviewed against another base would carry over to a pull request into
main with that head, whose diff nobody reviewed. A pull request into another base is
pending, and when a pull request into main shares its head, only the pull requests into
main decide that head's status.

A changed base changes what the head's review covered, so after the pull request's base
last changed, an approval or clean bot verdict counts only if it is newer than the change.
The bot edits its summary in place and an edit may carry over an older record, so a clean
summary then also needs a bot receipt or review of the head made after the change. Change
requests and findings still count, so a base change never clears a failure.

Both local agents post as the same GitHub account, so GitHub's own approvals cannot
express a review between them. Decisions count only from that account, given by
--agent-login, and the track named in the comment identifies the reviewer. A new head,
including a merge from main, needs fresh approvals.

Threat model: the gate is a process check that cooperating agents follow, not a boundary
against a hostile agent. Both agents post as the owner's account and run as the same
user, so the track label in a decision is trusted. An agent could label its own comment
as the other track's, and nothing here can tell. The same account's admin rights could
also remove branch protection outright, so separate identities alone would not change
that. The owner accepted this on 2026-12-06 (#283). What the gate does defend against is
what a pull request itself can do: change the workflow or script that judges it, keep
formal reviews from reaching it, write its own status, or carry reviews over to a new head
or base.

The bot's verdicts on the head are read in time order: its summary, its receipts and its
formal reviews. The newest decides, so an older clean summary gives way to later findings
and a newer clean code review clears older ones. A clean verdict tied with findings in the
same second fails closed. The bot edits one summary for both reviews, and an edit for the
security review carries the code record over unchanged, so the summary's update time
doesn't date a clean code record. Nor does a receipt, which names only a prefix that
another commit can share. A clean code record therefore dates from the summary's creation:
it counts while no later findings on the head exist, and once a formal code review finds
something, only a clean verdict naming the full commit clears it.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import traceback

CONTEXT = "cross-track-review"
AGENTS = {"A": "Claude", "B": "Codex"}
BOT = "chatgpt-codex-connector[bot]"
TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}
TRACK_LINE = re.compile(r"^[ \t]*Track:[ \t]*([AB])[ \t]*$", re.MULTILINE)
DECISION = re.compile(r"^Track ([AB]) \((Claude|Codex)\) (approves|requests changes on)\s+`?([0-9a-f]{40})`?(?:[.:,;]|\s|$)")
BOT_CLEAN = "Codex Review: Didn't find any major issues"
BOT_COMMIT = re.compile(r"Reviewed commit:\**\s*`([0-9a-f]{7,40})`")
# A formal review whose body names this is a security review, whatever it finds.
BOT_SECURITY = "Codex Security Review"
# The workflow that hands formal reviews to the gate, which runs a pull request's own copy.
HANDOFF = ".github/workflows/cross-track-review-event.yml"
# The branch that requires the status; pull requests into any other base never pass.
BRANCH = "main"
BOT_STATE = re.compile(r"<!-- codex-review-state:v1 (\{.*?\}) -->")
DESCRIPTION_LIMIT = 140
# More open pull requests than this with one head fail it unread, to bound a run's API calls.
SHARED_LIMIT = 5
# GitHub runs at most this many jobs from one matrix.
MATRIX_LIMIT = 256
# The account statuses appear under when written with the workflow's own token; --writer
# names the gate's app instead when the workflow writes with the app's token.
WRITER = "github-actions[bot]"
# Timeline events after which earlier approvals no longer describe the pull request's diff.
BASE_EVENTS = {"base_ref_changed", "base_ref_force_pushed", "automatic_base_change_succeeded"}


def author_track(body):
    """The track a pull request's description names, or None if it names none or both."""
    tracks = set(TRACK_LINE.findall((body or "").replace("\r\n", "\n").replace("\r", "\n")))
    return tracks.pop() if len(tracks) == 1 else None


def decision(body):
    """(track, verdict, sha) from a comment whose first non-blank line is a review decision."""
    first = next((line for line in (body or "").splitlines() if line.strip()), "")
    # Bold or italic markers may wrap all or part of the line; neither a SHA nor a track label contains them.
    match = DECISION.match(re.sub(r"[*_]", "", first).strip())
    if not match or AGENTS[match.group(1)] != match.group(2):
        return None
    verdict = "approves" if match.group(3) == "approves" else "requests changes"
    return match.group(1), verdict, match.group(4)


def bot_commit(body):
    match = BOT_COMMIT.search(body or "")
    return match.group(1) if match else None


def base_changed(events):
    """When the pull request's base last changed, from its issue events, or None if it never did."""
    times = [event["created_at"] for event in events if event.get("event") in BASE_EVENTS]
    return max(times) if times else None


def peer_verdict(comments, reviewer, head, agent_login, since=None):
    """The reviewer track's latest decision on the head commit, with the comment that made it.

    An approval no newer than `since`, the last base change, reviewed another diff and is
    skipped; a change request counts whenever it was made.
    """
    latest = None
    # An edited comment carries the reviewer's current decision, so it counts from its last update.
    for comment in sorted(comments, key=lambda item: (item.get("updated_at") or item["created_at"], item["id"])):
        if comment["user"]["login"] != agent_login or comment.get("author_association") not in TRUSTED:
            continue
        found = decision(comment.get("body"))
        if found and found[0] == reviewer and found[2] == head:
            when = comment.get("updated_at") or comment["created_at"]
            if found[1] == "approves" and since is not None and when <= since:
                continue
            latest = (found[1], comment)
    return latest


def bot_summary(body, head):
    """(code, security) verdicts on head from the bot's review summary, or None if it has no record.

    The summary holds a code review and a security review, each naming the full commit it
    covers. Each verdict is clean, suggestions, running, or None when that review is not of
    head or has not decided. The code review is clean only when it records no findings.
    """
    match = BOT_STATE.search(body or "")
    if not match:
        return None
    try:
        state = json.loads(match.group(1))
        code, security = state.get("code_review"), state.get("security_review")
    except (ValueError, AttributeError):
        return None
    verdicts = []
    for review in (code, security):
        if not isinstance(review, dict) or review.get("commit_sha") != head:
            verdicts.append(None)
        elif review.get("status") != "completed":
            verdicts.append("running")
        elif review.get("has_any_findings") is True or review.get("has_unresolved_findings") is True:
            verdicts.append("suggestions")
        else:
            # A finished security review records no findings as null; a clean code review says false.
            verdicts.append("clean" if review is security or review.get("has_any_findings") is False else None)
    return tuple(verdicts)


def latest(events):
    """(verdict, source) of the latest events; a clean verdict tied with findings fails closed."""
    if not events:
        return None
    newest = max(event[0] for event in events)
    tied = [event for event in events if event[0] == newest]
    verdict = "suggestions" if any(event[1] == "suggestions" for event in tied) else "clean"
    return next(event[1:] for event in tied if event[1] == verdict)


def bot_verdict(comments, reviews, head, since=None):
    """The Codex bot's verdict on the head commit: (clean or suggestions, source), or None while waiting.

    Code reviews are read in time order. The security review is a separate gate that no
    code review overrides: its findings on head fail, and while the summary's latest record
    shows it running on head the gate waits. After a base change at `since`, a clean
    verdict counts only if newer, and a clean summary only once the bot has posted a
    receipt naming the full head commit ID or a formal review of the head since, because an
    edit can carry over an older record.
    """
    def stale(when):
        return since is not None and when <= since

    # Only a new clean code review is fresh evidence: a clean receipt naming the full head commit
    # ID, or an undismissed clean formal code review of it. A receipt's ten-digit prefix can name
    # another commit too. Findings, dismissals and security reviews are not fresh evidence.
    fresh = since is None or any(
        comment["user"]["login"] == BOT and comment["created_at"] > since and BOT_CLEAN in (comment.get("body") or "")
        and bot_commit(comment["body"]) == head for comment in comments) or any(
        review["user"]["login"] == BOT and review.get("commit_id") == head and review["submitted_at"] > since
        and review.get("state") != "DISMISSED" and BOT_CLEAN in (review.get("body") or "")
        and BOT_SECURITY not in (review.get("body") or "") for review in reviews)
    code, security = [], []
    for comment in comments:
        if comment["user"]["login"] != BOT:
            continue
        summary = bot_summary(comment.get("body"), head)
        # The bot edits its summary in place as reviews finish.
        updated = comment.get("updated_at") or comment["created_at"]
        if summary:
            if summary[0] == "suggestions":
                code.append((updated, "suggestions", comment))
            elif summary[0] == "clean" and fresh and not stale(comment["created_at"]):
                # An edit for the security review carries the code record over, and a receipt
                # names only a prefix, so neither dates a clean record: it never outranks later
                # findings on the head.
                code.append((comment["created_at"], "clean", comment))
            if summary[1]:
                security.append((updated, summary[1], comment))
        elif (BOT_CLEAN in (comment.get("body") or "") and bot_commit(comment["body"]) == head
                and not stale(comment["created_at"])):
            # Only the full commit ID binds a receipt to this head.
            code.append((comment["created_at"], "clean", comment))
    for review in reviews:
        if review["user"]["login"] == BOT and review.get("commit_id") == head and review.get("state") != "DISMISSED":
            body = review.get("body") or ""
            if BOT_SECURITY in body:
                security.append((review["submitted_at"], "suggestions", review))
            elif BOT_CLEAN not in body:
                code.append((review["submitted_at"], "suggestions", review))
            elif not stale(review["submitted_at"]):
                code.append((review["submitted_at"], "clean", review))
    findings = [event for event in security if event[1] == "suggestions"]
    if findings:
        return max(findings, key=lambda event: event[0])[1:]
    verdict = latest(code)
    if verdict and verdict[0] == "suggestions":
        return verdict
    if security:
        newest = max(event[0] for event in security)
        if any(event[1] == "running" for event in security if event[0] == newest):
            return None
    return verdict


def changes_handoff(pull, files):
    """Whether the pull request's files include the review hand-off, or might.

    `files` is GitHub's list of the pull request's changed files, which stops at 3,000; a
    pull request with more changed files than the list holds might change it too.
    """
    names = {name for item in files for name in (item.get("filename"), item.get("previous_filename")) if name}
    return HANDOFF in names or pull.get("changed_files", 0) > len(files)


def evaluate(pull, comments, reviews, agent_login, since=None, files=(), branch=BRANCH):
    """The commit status for a pull request: state, description and the comment it rests on.

    `since` is when the pull request's base last changed, or None if it never did. `files`
    is GitHub's list of its changed files, and `branch` the only base that can pass.
    """
    head = pull["head"]["sha"]
    short = head[:8]
    target = (pull.get("base") or {}).get("ref")
    if target != branch:
        return {"state": "pending", "target": None,
            "description": f"Targets {target}; only pull requests into {branch} can pass"[:DESCRIPTION_LIMIT]}
    author = author_track(pull.get("body"))
    if author is None:
        return {"state": "failure", "target": None,
            "description": "Add exactly one line 'Track: A' or 'Track: B' to the PR description"}
    if changes_handoff(pull, files):
        return {"state": "failure", "target": None,
            "description": f"Changes or may change {HANDOFF}; replace it as support/ci/INTEGRATION.md describes"}
    reviewer = "B" if author == "A" else "A"
    name = f"Track {reviewer} ({AGENTS[reviewer]})"
    # The status links to what blocks the merge, or else to the approval it rests on.
    failures, waiting, blocking, supporting = [], [], [], []
    peer = peer_verdict(comments, reviewer, head, agent_login, since)
    if peer is None:
        waiting.append(f"{name} approval")
    elif peer[0] == "requests changes":
        failures.append(f"{name} requested changes")
        blocking.append(peer[1].get("html_url"))
    else:
        supporting.append(peer[1].get("html_url"))
    bot = bot_verdict(comments, reviews, head, since)
    if bot is None:
        waiting.append("a clean Codex bot review")
    elif bot[0] == "suggestions":
        failures.append("the Codex bot suggested changes")
        blocking.append(bot[1].get("html_url"))
    target = next((url for url in blocking + supporting if url), None)
    if failures:
        state, text = "failure", "; ".join(failures) + f" on {short}"
    elif waiting:
        changed = " since its base changed" if since is not None else ""
        state, text = "pending", "Waiting for " + " and ".join(waiting) + f" of {short}{changed}"
    else:
        state, text = "success", f"{name} and the Codex bot approved {short}"
    return {"state": state, "description": text[:DESCRIPTION_LIMIT], "target": target}


def api(*arguments):
    return subprocess.run(["gh", "api", *arguments], capture_output=True, text=True, check=True).stdout


def listing(path):
    output = api("--paginate", path, "--jq", ".[]")
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def heads(pulls):
    """The open pull requests grouped by head commit, each group's numbers in ascending order."""
    groups = {}
    for pull in sorted(pulls, key=lambda item: item["number"]):
        if pull.get("state") == "open":
            groups.setdefault(pull["head"]["sha"], []).append(pull["number"])
    return groups


def combine(results):
    """One status for a commit from the statuses of the open pull requests it heads.

    GitHub keeps one status per commit, so every pull request with that head must pass
    before it does. The first blocking pull request decides: failure before pending, then
    the lowest number. When several share the head, the description names the deciding one.
    """
    rank = {"failure": 0, "pending": 1, "success": 2}
    number, status = min(results, key=lambda item: (rank[item[1]["state"]], item[0]))
    if len(results) > 1:
        status = dict(status, description=f"#{number}: {status['description']}"[:DESCRIPTION_LIMIT])
    return number, status


def unchanged(statuses, status, target, writer=WRITER):
    """Whether the newest cross-track-review status on a commit, written by the gate, already says this.

    GitHub keeps at most 1,000 statuses per commit and context, so a run writes only when
    the state, description or target would change.
    """
    latest = next((item for item in statuses if item.get("context") == CONTEXT), None)
    return (latest is not None and (latest.get("creator") or {}).get("login") == writer
        and latest.get("state") == status["state"] and latest.get("description") == status["description"]
        and latest.get("target_url") == target)


def record(options, base, head, numbers, bases=None):
    if bases:
        # A pull request into another base never decides a head that one into main shares.
        numbers = [number for number in numbers if bases.get(number) == options.branch] or numbers
    if len(numbers) > SHARED_LIMIT:
        status = {"state": "failure", "target": None,
            "description": f"More than {SHARED_LIMIT} open pull requests share this head; close the extra ones"}
        write(options, base, head, numbers, min(numbers), status)
        return
    results = []
    for number in numbers:
        pull = json.loads(api(f"{base}/pulls/{number}"))
        if pull["state"] != "open" or pull["head"]["sha"] != head:
            # It closed or moved on since the listing; the run its event started covers it.
            continue
        comments = listing(f"{base}/issues/{number}/comments")
        reviews = listing(f"{base}/pulls/{number}/reviews")
        since = base_changed(listing(f"{base}/issues/{number}/events?per_page=100"))
        files = listing(f"{base}/pulls/{number}/files?per_page=100")
        status = evaluate(pull, comments, reviews, options.agent_login, since, files, options.branch)
        results.append((number, status, pull["base"]["ref"] == options.branch))
    if not results:
        return
    # A pull request into another base never decides a head that one into main shares.
    number, status = combine([item[:2] for item in results if item[2]] or [item[:2] for item in results])
    write(options, base, head, [item[0] for item in results], number, status)


def write(options, base, head, numbers, number, status):
    """Records a head's status unless the gate's newest status there already says it."""
    # A stable link when no comment decides, so an unchanged verdict needs no new status.
    target = status["target"] or f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{options.repo}/pull/{number}"
    same = unchanged(listing(f"{base}/commits/{head}/statuses?per_page=100"), status, target, options.writer)
    print(json.dumps({"pull_requests": numbers, "head": head, **status, "target": target,
        "unchanged": same}))
    if not options.dry_run and not same:
        api("-X", "POST", f"{base}/statuses/{head}", "-f", f"state={status['state']}",
            "-f", f"context={CONTEXT}", "-f", f"description={status['description']}", "-f", f"target_url={target}")


def list_heads(options, base):
    """The heads to evaluate, as a GitHub Actions output: a JSON list of full commit IDs."""
    if options.head is not None:
        found = [options.head]
    elif options.pull_request is not None:
        pull = json.loads(api(f"{base}/pulls/{options.pull_request}"))
        found = [pull["head"]["sha"]] if pull["state"] == "open" else []
    else:
        found = list(heads(listing(f"{base}/pulls?state=open&per_page=100")))
    if len(found) > MATRIX_LIMIT:
        print(f"::warning::{len(found)} open heads; evaluating the first {MATRIX_LIMIT}", file=sys.stderr)
    print(f"heads={json.dumps(found[:MATRIX_LIMIT])}")


def short_of_quota(fraction):
    """Whether the token has less than `fraction` of its hourly API quota left. Reading it costs none."""
    core = json.loads(api("rate_limit"))["resources"]["core"]
    if core["remaining"] >= core["limit"] * fraction:
        return False
    print(f"::warning::{core['remaining']} of {core['limit']} API calls left; keeping the rest for the agents' "
        "and the bot's events, so the schedule records this head", file=sys.stderr)
    return True


def full_commit(text):
    if not re.fullmatch(r"[0-9a-f]{40}", text):
        raise argparse.ArgumentTypeError(f"not a full commit ID: {text!r}")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--agent-login", required=True, help="the account both agents post decisions from")
    parser.add_argument("--pull-request", type=int, help="only the head of this pull request, for a local check")
    parser.add_argument("--head", type=full_commit, help="only the open pull requests with this full head commit ID")
    parser.add_argument("--writer", default=WRITER, help="the account the gate's statuses appear under")
    parser.add_argument("--branch", default=BRANCH, help="the protected branch, the only base that can pass")
    parser.add_argument("--dry-run", action="store_true", help="print the statuses without recording them")
    parser.add_argument("--list-heads", action="store_true",
        help="print the heads to evaluate as a GitHub Actions output, and record nothing")
    parser.add_argument("--reserve", type=float, default=0.0,
        help="evaluate nothing when less than this share of the hourly API quota is left")
    options = parser.parse_args()
    base = f"repos/{options.repo}"
    if options.reserve and short_of_quota(options.reserve):
        if options.list_heads:
            print("heads=[]")
        return 0
    if options.list_heads:
        list_heads(options, base)
        return 0
    pulls = listing(f"{base}/pulls?state=open&per_page=100")
    bases = {pull["number"]: (pull.get("base") or {}).get("ref") for pull in pulls}
    groups = heads(pulls)
    if options.pull_request is not None:
        groups = {head: numbers for head, numbers in groups.items() if options.pull_request in numbers}
        if not groups:
            print(f"#{options.pull_request} is not open; no status recorded")
    if options.head is not None:
        groups = {head: numbers for head, numbers in groups.items() if head == options.head}
        if not groups:
            print(f"No open pull request has head {options.head}; no status recorded")
    failed = []
    for head, numbers in groups.items():
        # A failure for one head must not leave every later head with its old status, such as
        # a success that new findings should revoke. GitHub refuses a status past 1,000 per
        # commit and context, a limit a pull request's own workflow can reach for its head.
        try:
            record(options, base, head, numbers, bases)
        except Exception as error:  # noqa: BLE001 - reported, and the run still fails
            failed.append(head)
            detail = getattr(error, "stderr", None) or traceback.format_exc()
            print(f"::error::no status recorded for #{', #'.join(map(str, numbers))} at {head}: {detail}",
                file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
