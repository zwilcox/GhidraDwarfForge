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
  with no findings. A security review of the head that the summary records must also have
  finished with no findings. A receipt reading "Didn't find any major issues" counts only
  when it names the full head commit ID; the bot's receipts name only a prefix, and another
  commit can share a prefix. A later verdict with findings on the same commit fails the gate.

Both local agents post as the same GitHub account, so GitHub's own approvals cannot
express a review between them. Decisions count only from that account, given by
--agent-login, and the track named in the comment identifies the reviewer. A new head,
including a merge from main, needs fresh approvals.

The bot's verdicts on the head are read in time order: its summary at its last update,
its receipts and its formal reviews. The newest decides, so an older clean summary gives
way to later findings and an updated clean summary clears older ones. A clean verdict
tied with findings in the same second fails closed.
"""

import argparse
import json
import os
import re
import subprocess
import sys

CONTEXT = "cross-track-review"
AGENTS = {"A": "Claude", "B": "Codex"}
BOT = "chatgpt-codex-connector[bot]"
TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}
TRACK_LINE = re.compile(r"^[ \t]*Track:[ \t]*([AB])[ \t]*$", re.MULTILINE)
DECISION = re.compile(r"^Track ([AB]) \((Claude|Codex)\) (approves|requests changes on)\s+`?([0-9a-f]{40})`?(?:[.:,;]|\s|$)")
BOT_CLEAN = "Codex Review: Didn't find any major issues"
BOT_COMMIT = re.compile(r"Reviewed commit:\**\s*`([0-9a-f]{7,40})`")
BOT_REVIEWS = ("code_review", "security_review")
BOT_STATE = re.compile(r"<!-- codex-review-state:v1 (\{.*?\}) -->")
DESCRIPTION_LIMIT = 140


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


def peer_verdict(comments, reviewer, head, agent_login):
    """The reviewer track's latest decision on the head commit, with the comment that made it."""
    latest = None
    # An edited comment carries the reviewer's current decision, so it counts from its last update.
    for comment in sorted(comments, key=lambda item: (item.get("updated_at") or item["created_at"], item["id"])):
        if comment["user"]["login"] != agent_login or comment.get("author_association") not in TRUSTED:
            continue
        found = decision(comment.get("body"))
        if found and found[0] == reviewer and found[2] == head:
            latest = (found[1], comment)
    return latest


def bot_summary(body, head):
    """clean or suggestions from the bot's review summary of head, or None while it decides nothing.

    The summary holds a code review and a security review, each naming the full commit it
    covers. Findings in either review of head are suggestions. The summary is clean only when
    the code review of head finished without findings and no security review of head is still
    running.
    """
    match = BOT_STATE.search(body or "")
    if not match:
        return None
    try:
        state = json.loads(match.group(1))
        reviews = {name: state.get(name) for name in BOT_REVIEWS}
    except (ValueError, AttributeError):
        return None
    current = {name: review for name, review in reviews.items()
        if isinstance(review, dict) and review.get("commit_sha") == head}
    if any(review.get("status") == "completed"
            and (review.get("has_any_findings") is True or review.get("has_unresolved_findings") is True)
            for review in current.values()):
        return "suggestions"
    if any(review.get("status") != "completed" for review in current.values()):
        return None
    code = current.get("code_review")
    return "clean" if code and code.get("has_any_findings") is False else None


def latest(events):
    """(verdict, source) of the latest events; a clean verdict tied with findings fails closed."""
    if not events:
        return None
    newest = max(event[0] for event in events)
    tied = [event for event in events if event[0] == newest]
    verdict = "suggestions" if any(event[1] == "suggestions" for event in tied) else "clean"
    return next(event[1:] for event in tied if event[1] == verdict)


def bot_verdict(comments, reviews, head):
    """The Codex bot's latest verdict on the head commit: clean or suggestions."""
    events = []
    for comment in comments:
        if comment["user"]["login"] != BOT:
            continue
        summary = bot_summary(comment.get("body"), head)
        if summary:
            # The bot edits its summary in place as reviews finish.
            events.append((comment.get("updated_at") or comment["created_at"], summary, comment))
        elif BOT_CLEAN in (comment.get("body") or "") and bot_commit(comment["body"]) == head:
            # Only the full commit ID binds a receipt to this head.
            events.append((comment["created_at"], "clean", comment))
    for review in reviews:
        if review["user"]["login"] == BOT and review.get("commit_id") == head and review.get("state") != "DISMISSED":
            verdict = "clean" if BOT_CLEAN in (review.get("body") or "") else "suggestions"
            events.append((review["submitted_at"], verdict, review))
    return latest(events)


def evaluate(pull, comments, reviews, agent_login):
    """The commit status for a pull request: state, description and the comment it rests on."""
    head = pull["head"]["sha"]
    short = head[:8]
    author = author_track(pull.get("body"))
    if author is None:
        return {"state": "failure", "target": None,
            "description": "Add exactly one line 'Track: A' or 'Track: B' to the PR description"}
    reviewer = "B" if author == "A" else "A"
    name = f"Track {reviewer} ({AGENTS[reviewer]})"
    # The status links to what blocks the merge, or else to the approval it rests on.
    failures, waiting, blocking, supporting = [], [], [], []
    peer = peer_verdict(comments, reviewer, head, agent_login)
    if peer is None:
        waiting.append(f"{name} approval")
    elif peer[0] == "requests changes":
        failures.append(f"{name} requested changes")
        blocking.append(peer[1].get("html_url"))
    else:
        supporting.append(peer[1].get("html_url"))
    bot = bot_verdict(comments, reviews, head)
    if bot is None:
        waiting.append("a clean Codex bot review")
    elif bot[0] == "suggestions":
        failures.append("the Codex bot suggested changes")
        blocking.append(bot[1].get("html_url"))
    target = next((url for url in blocking + supporting if url), None)
    if failures:
        state, text = "failure", "; ".join(failures) + f" on {short}"
    elif waiting:
        state, text = "pending", "Waiting for " + " and ".join(waiting) + f" of {short}"
    else:
        state, text = "success", f"{name} and the Codex bot approved {short}"
    return {"state": state, "description": text[:DESCRIPTION_LIMIT], "target": target}


def api(*arguments):
    return subprocess.run(["gh", "api", *arguments], capture_output=True, text=True, check=True).stdout


def listing(path):
    output = api("--paginate", path, "--jq", ".[]")
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pull-request", required=True, type=int)
    parser.add_argument("--agent-login", required=True, help="the account both agents post decisions from")
    parser.add_argument("--dry-run", action="store_true", help="print the status without recording it")
    options = parser.parse_args()
    base = f"repos/{options.repo}"
    pull = json.loads(api(f"{base}/pulls/{options.pull_request}"))
    if pull["state"] != "open":
        print(f"#{options.pull_request} is {pull['state']}; no status recorded")
        return 0
    comments = listing(f"{base}/issues/{options.pull_request}/comments")
    reviews = listing(f"{base}/pulls/{options.pull_request}/reviews")
    status = evaluate(pull, comments, reviews, options.agent_login)
    run = os.environ.get("GITHUB_RUN_ID")
    target = status["target"] or (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{options.repo}"
        f"/actions/runs/{run}" if run else pull["html_url"])
    print(json.dumps({"pull_request": options.pull_request, "head": pull["head"]["sha"], **status, "target": target}))
    if not options.dry_run:
        api("-X", "POST", f"{base}/statuses/{pull['head']['sha']}", "-f", f"state={status['state']}",
            "-f", f"context={CONTEXT}", "-f", f"description={status['description']}", "-f", f"target_url={target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
