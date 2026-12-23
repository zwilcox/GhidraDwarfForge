"""Reconcile validated main merges with numbered GitHub Releases, oldest first."""
import argparse
import io
from itertools import chain, count
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode
import zipfile

from numbered_assets import MAJOR, RELEASE_NUMBER, assemble, digest

WORKFLOW = ".github/workflows/numbered-release.yml"
CI_PATH = ".github/workflows/ci.yml"
SOURCE = "ghidra-dwarf-forge-extension"
SERIES = f"v{MAJOR}."


def output(*args):
    return subprocess.check_output(args, text=True).strip()


class GitHub:
    def __init__(self, repository):
        self.repository = repository
        self.root = f"repos/{repository}/"

    def get(self, path):
        return json.loads(output("gh", "api", self.root + path))

    def pages(self, path):
        separator = "&" if "?" in path else "?"
        # Emit one JSON document per page, including pages wrapped in a GitHub response object.
        pages = output("gh", "api", "--paginate", "--jq", "@json", self.root + path + separator + "per_page=100")
        return [json.loads(line) for line in pages.splitlines()]

    def releases(self):
        return {r["tag_name"]: r for page in self.pages("releases") for r in page
                if r["tag_name"].startswith("v") and RELEASE_NUMBER.fullmatch(r["tag_name"][1:])}

    def is_merge(self, sha, parents):
        if len(parents) > 1:
            return True
        return any(pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == self.repository
                   and pr["merged_at"] and pr["merge_commit_sha"] == sha
                   for page in self.pages(f"commits/{sha}/pulls") for pr in page)

    def ci(self, sha):
        path = f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}"
        runs = [r for page in self.pages(path) for r in page["workflow_runs"]
                if self.matches(r, sha)]
        if len(runs) > 1:
            raise ValueError(f"ambiguous main CI runs for {sha}")
        return runs[0] if runs else None

    def matches(self, run, sha):
        return (run["head_sha"] == sha and run["head_branch"] == "main" and run["event"] == "push"
                and run["path"] == CI_PATH and run["head_repository"]["full_name"] == self.repository)

    def artifact(self, run_id):
        pages = self.pages(f"actions/runs/{run_id}/artifacts")
        named = [a for page in pages for a in page["artifacts"] if a["name"] == SOURCE]
        if not named:
            raise ValueError(f"main CI run {run_id} has no extension artifact")
        # actions/download-artifact resolves same-name uploads from re-runs by highest ID.
        artifact = max(named, key=lambda a: a["id"])
        if artifact["expired"]:
            raise ValueError(f"the validated extension from main CI run {run_id} expired")
        return artifact

    def download(self, path, *, release_asset=False):
        headers = ["-H", "Accept: application/octet-stream"] if release_asset else []
        return subprocess.check_output(["gh", "api", *headers, self.root + path])

    def tag(self, tag):
        refs = self.get(f"git/matching-refs/tags/{tag}")
        return next((r["object"] for r in refs if r["ref"] == f"refs/tags/{tag}"), None)

    def create_draft(self, tag, sha, notes):
        fields = {"tag_name": tag, "target_commitish": sha, "name": f"GhidraDwarfForge {tag}",
                  "body": notes, "draft": True}
        return json.loads(subprocess.check_output(["gh", "api", "-X", "POST", self.root + "releases",
                                                   "--input", "-"], input=json.dumps(fields).encode()))

    def discard_starter(self, ident):
        subprocess.run(["gh", "api", "-X", "DELETE", self.root + f"releases/assets/{ident}"], check=True)

    def upload(self, release_id, path):
        url = f"https://uploads.github.com/{self.root}releases/{release_id}/assets?" + urlencode({"name": path.name})
        media = {".zip": "application/zip", ".gz": "application/gzip"}.get(path.suffix, "text/plain")
        subprocess.run(["gh", "api", "--silent", "-X", "POST", url, "--input", str(path),
                        "-H", f"Content-Type: {media}", "-H", f"Content-Length: {path.stat().st_size}"], check=True)

    def create_tag(self, tag, sha):
        subprocess.run(["gh", "api", "--silent", "-X", "POST", self.root + "git/refs",
                        "-f", f"ref=refs/tags/{tag}", "-f", f"sha={sha}"], check=True)

    def publish_draft(self, release_id):
        return json.loads(output("gh", "api", "-X", "PATCH", self.root + f"releases/{release_id}", "-F", "draft=false"))


def source_marker(item):
    return "<!-- forge-numbered-release " + json.dumps(item, sort_keys=True, separators=(",", ":")) + " -->"


def release_source(release):
    match = re.search(r"^<!-- forge-numbered-release (\{.*\}) -->$", release["body"] or "", re.M)
    if not match:
        raise ValueError("existing release has no Forge source record")
    return json.loads(match[1])


def queue(github, history, releases):
    def number(tag):
        major, minor = tag[1:].split(".")
        return int(major), int(minor)

    finished = sorted((number(tag), tag) for tag, release in releases.items() if not release["draft"])
    published = [(minor, tag) for (major, minor), tag in finished if major == MAJOR]
    start = 0
    commits = [sha for sha, _ in history]
    numbers = [n for n, _ in published]
    if numbers != list(range(len(numbers))):
        raise ValueError("numbered release history is not contiguous")
    if finished and finished[-1][0][0] > MAJOR:
        raise ValueError(f"{finished[-1][1]} is newer than the v{MAJOR} series")
    # A new series continues after the newest release of an earlier one.
    if finished:
        tag = finished[-1][1]
        last = output("git", "rev-parse", f"refs/tags/{tag}^{{commit}}")
        record = release_source(releases[tag])
        if record["tag"] != tag or record["sha"] != last:
            raise ValueError(f"published {tag} and its tested commit disagree")
        start = commits.index(last) + 1
    # Raising MAJOR does not renumber a partial draft of the earlier series. Finish that first.
    newest = finished[-1][0] if finished else (0, 0)
    earlier = sorted(number(tag) for tag, release in releases.items()
                     if release["draft"] and newest < number(tag) < (MAJOR, 0))
    tags = chain((f"v{major}.{minor}" for major, minor in earlier), (f"{SERIES}{n}" for n in count(len(published))))
    tag = next(tags)
    # A partial draft has already reserved this position. A re-run of an older,
    # previously failed merge cannot take its number.
    reserved = releases.get(tag)
    if reserved:
        reserved_sha = release_source(reserved)["sha"]
        start = commits.index(reserved_sha, start)
    result = []
    for sha, parents in history[start:]:
        if not github.is_merge(sha, parents):
            continue
        run = github.ci(sha)
        draft = releases.get(tag)
        if not run:
            if draft and draft["target_commitish"] == sha:
                raise ValueError(f"the main CI run for the unfinished {tag} is missing")
            # Without a push run there is no validated archive to release. Later merges contain this one.
            print(f"No release for {sha}: it has no main CI run", flush=True)
            continue
        if run["status"] != "completed":
            break
        if run["conclusion"] != "success":
            if draft and draft["target_commitish"] == sha:
                raise ValueError(f"CI for the unfinished {tag} is no longer successful")
            continue
        if draft:
            item = release_source(draft)
            if item["sha"] != sha or item["tag"] != tag or draft["target_commitish"] != sha:
                raise ValueError(f"existing {tag} belongs to a different commit")
        else:
            source = github.artifact(run["id"])
            item = dict(sha=sha, tag=tag, run=run["id"], artifact=source["id"], digest=source["digest"])
        result.append(item)
        tag = next(tags)
    return result


def plan(github):
    # The first main merge adding this workflow activates publication. Do not backfill old releases.
    first = output("git", "log", "-1", "--first-parent", "--diff-filter=A", "--format=%H", "--", WORKFLOW)
    if not first:
        raise ValueError("numbered release workflow activation is missing")
    lines = output("git", "rev-list", "--reverse", "--first-parent", "--parents", f"{first}^..HEAD")
    history = [(sha, parents) for sha, *parents in (line.split() for line in lines.splitlines())]
    return queue(github, history, github.releases())


def verify_run(github, item):
    run = github.get(f"actions/runs/{item['run']}")
    if (not github.matches(run, item["sha"]) or run["status"] != "completed" or run["conclusion"] != "success"):
        raise ValueError(f"main CI has not passed for {item['sha']}")


def prepare(github, item, directory):
    verify_run(github, item)
    ident = item["artifact"]
    source = github.get(f"actions/artifacts/{ident}")
    workflow_run = source["workflow_run"]
    if (source["name"] != SOURCE or source["expired"] or source["digest"] != item["digest"]
            or workflow_run["id"] != item["run"] or workflow_run["head_sha"] != item["sha"]):
        raise ValueError("CI artifact identity or digest changed")
    raw = github.download(f"actions/artifacts/{ident}/zip")
    if "sha256:" + digest(raw) != item["digest"]:
        raise ValueError("downloaded CI artifact checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as outer:
        entry, = outer.infolist()
        if entry.is_dir() or not entry.filename.endswith(".zip"):
            raise ValueError("CI artifact must contain one extension ZIP")
        assemble(io.BytesIO(outer.read(entry)), item["tag"][1:], directory)


def release_notes(item, sums, ghidra):
    return (f"GhidraDwarfForge {item['tag']} for Ghidra {ghidra}.\n\n"
            "In Ghidra, open **File → Install Extensions**, select **+**, choose the ZIP "
            "and restart. For manual installation, extract the tarball into your Ghidra "
            "user extensions directory and restart.\n\n"
            "Download both archives and `SHA256SUMS`, then run `sha256sum -c SHA256SUMS`.\n\n"
            f"```text\n{sums}```\n\nValidated commit `{item['sha']}`.\n\n{source_marker(item)}\n")


def verify_assets(github, release, files):
    if {a["name"] for a in release["assets"]} != files.keys():
        raise ValueError("incomplete release assets")
    for asset in release["assets"]:
        data = github.download(f"releases/assets/{asset['id']}", release_asset=True)
        if data != files[asset["name"]].read_bytes():
            raise ValueError(f"uploaded asset differs from verified download: {asset['name']}")


def publish(github, item, directory):
    verify_run(github, item)
    tag, sha = item["tag"], item["sha"]
    zipped, = directory.glob("*.zip")
    archive_name = re.fullmatch(re.escape(tag[1:]) + r"_ghidra_version_([0-9]+(?:\.[0-9]+)+)\.zip", zipped.name)
    if not archive_name:
        raise ValueError("prepared filename and tag disagree")
    tarred = zipped.with_suffix(".tar.gz")
    sums = directory / "SHA256SUMS"
    files = {p.name: p for p in (tarred, zipped, sums)}
    expected = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted([tarred, zipped]))
    if sums.read_text() != expected:
        raise ValueError("prepared archive checksums disagree")
    notes = release_notes(item, expected, archive_name[1])
    release = github.releases().get(tag)
    if release is None:
        if github.tag(tag):
            raise ValueError(f"tag {tag} already exists without a matching Forge release")
        # The list endpoint can still omit a draft immediately after a successful POST.
        release = github.create_draft(tag, sha, notes)
    release_id = release["id"]

    def verify_identity(record):
        if (record["id"] != release_id or record["tag_name"] != tag or release_source(record) != item
                or record["target_commitish"] != sha):
            raise ValueError(f"refusing to change unrelated release {tag}")

    verify_identity(release)
    present = {asset["name"]: asset for asset in release["assets"]}
    if set(present) - files.keys():
        raise ValueError(f"unexpected assets on {tag}")
    for name, path in files.items():
        asset = present.get(name)
        if asset and release["draft"] and asset["state"] == "starter" and asset["size"] == 0:
            # GitHub can leave an empty starter asset after an interrupted upload.
            github.discard_starter(asset["id"])
            asset = None
        if asset is None:
            if not release["draft"]:
                raise ValueError(f"missing published asset {name}")
            github.upload(release_id, path)
    updated = github.get(f"releases/{release_id}")
    verify_identity(updated)
    verify_assets(github, updated, files)
    # Bind the tag before switching the draft to public; never move an existing tag.
    ref = github.tag(tag)
    if ref is None and updated["draft"]:
        github.create_tag(tag, sha)
        ref = github.tag(tag)
    if not ref or ref["type"] != "commit" or ref["sha"] != sha:
        raise ValueError(f"tag {tag} is not bound to the validated SHA")
    was_draft = updated["draft"]
    final = github.publish_draft(release_id) if was_draft else updated
    verify_identity(final)
    if github.tag(tag) != ref or final["draft"]:
        raise ValueError(f"release {tag} does not point at {sha}")
    if was_draft:
        verify_assets(github, final, files)
    print(f"Published and verified {tag} at {sha}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "prepare", "publish"))
    args = parser.parse_args()
    github = GitHub(os.environ["GITHUB_REPOSITORY"])
    if args.action == "plan":
        result = json.dumps(plan(github), separators=(",", ":"))
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            print("releases=" + result, file=stream)
        print(result)
    elif args.action == "prepare":
        directory = Path("downloads")
        directory.mkdir()
        prepare(github, json.loads(os.environ["CANDIDATE"]), directory)
    else:
        items = json.loads(os.environ["RELEASES"])
        root = Path("verified")
        for item in items:
            directory = root / item["tag"]
            # download-artifact extracts a single match directly into its destination.
            if len(items) == 1 and not directory.is_dir():
                directory = root
            publish(github, item, directory)


if __name__ == "__main__":
    main()
