#!/usr/bin/env python3
"""Exercise main CI ordering, artifact promotion and partial GitHub Releases offline."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from contextlib import chdir

import numbered_assets as assets
import numbered_release as releases


def fixture(legacy=False):
    root = assets.ROOT
    files = {root: b"", root + "support/": b"", root + "support/tool": b"#!/bin/sh\nexit 0\n",
             root + "lib/": b"", root + "lib/plugin.jar": b"binary\0payload\xff",
             root + "LICENSE": b"license\n",
             root + "extension.properties": b"name=GhidraDwarfForge\nversion=12.2\n",
             assets.MANIFEST: b"ghidra-version=12.2\n"}
    if legacy:
        files[assets.VERSION] = b"0.1.0-alpha.2\n"
        files[assets.MANIFEST] = b"release-version=0.1.0-alpha.2\n" + files[assets.MANIFEST]
    files[assets.SUMS] = assets.manifest_sums(files)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, data in files.items():
            member = zipfile.ZipInfo(name)
            mode = stat.S_IFDIR | 0o755 if member.is_dir() else stat.S_IFREG | (0o755 if name.endswith("tool") else 0o644)
            member.external_attr = mode << 16
            archive.writestr(member, data)
    return buf.getvalue()


class Service(releases.GitHub):
    def __init__(self):
        super().__init__("owner/forge")
        self.runs = {}
        self.records = {}
        self.tags = {}
        self.data = {}
        self.main_history = {}
        self.interrupt = None
        self.uploads = []
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("validated.zip", fixture())
        self.archive = bundle.getvalue()

    def add(self, index, status, conclusion=None):
        sha = f"{index:040x}"
        self.main_history[sha] = ["parent-one", "parent-two"]
        self.runs[sha] = dict(id=index, head_sha=sha, path=releases.CI_PATH, head_branch="main",
                              head_repository={"full_name": self.repository}, event="push",
                              status=status, conclusion=conclusion)
        return sha

    def ci(self, sha):
        return self.runs.get(sha)

    def get(self, path):
        ident = int(path.split("/")[-1])
        if path.startswith("releases/"):
            return next(record for record in self.records.values() if record["id"] == ident)
        if path.startswith("actions/runs/"):
            return self.runs[f"{ident:040x}"]
        if not path.startswith("actions/artifacts/"):
            raise AssertionError(path)
        return self.artifact(ident)

    def artifact(self, ident):
        return dict(id=ident, name=releases.SOURCE, expired=False, digest="sha256:" + assets.digest(self.archive),
                    workflow_run={"head_sha": f"{ident:040x}", "id": ident})

    def download(self, path, *, release_asset=False):
        return self.data[int(path.split("/")[-1])] if release_asset else self.archive

    def releases(self):
        return self.records

    def tag(self, tag):
        return self.tags.get(tag)

    def create_draft(self, tag, sha, notes):
        if tag in self.records:
            raise AssertionError("duplicate release")
        self.records[tag] = dict(id=len(self.records) + 101, tag_name=tag, draft=True, target_commitish=sha,
                                 body=notes, assets=[])
        return self.records[tag]

    def upload(self, release_id, path):
        record = self.get(f"releases/{release_id}")
        ident = len(self.data) + 1
        failed = self.interrupt == path.name
        self.data[ident] = b"" if failed else path.read_bytes()
        record["assets"].append(dict(id=ident, name=path.name, state="starter" if failed else "uploaded",
                                               size=len(self.data[ident])))
        if failed:
            self.interrupt = None
            raise ConnectionError("interrupted upload")
        self.uploads.append((record["tag_name"], path.name))

    def discard_starter(self, ident):
        for record in self.records.values():
            record["assets"] = [a for a in record["assets"] if a["id"] != ident]
        # Keep IDs unique, as on GitHub.

    def create_tag(self, tag, sha):
        if tag in self.tags:
            raise AssertionError("tag overwrite")
        self.tags[tag] = {"sha": sha, "type": "commit"}

    def publish_draft(self, release_id):
        record = self.get(f"releases/{release_id}")
        record["draft"] = False
        return record

    def pending(self):
        with patch.object(releases, "output", side_effect=lambda *args: self.tags[args[-1].removeprefix("refs/tags/").removesuffix("^{commit}")]["sha"]):
            return releases.queue(self, list(self.main_history.items()), self.records)


class NumberedRelease(unittest.TestCase):
    def setUp(self):
        # These cases number the v1 series, whichever series main is on.
        self.enterContext(patch.multiple(releases, MAJOR=1, SERIES="v1."))

    def test_publish_command_uses_download_artifact_layout(self):
        # A retry may still download an already published tag alongside the planned one.
        for planned, downloaded in ((1, 1), (2, 2), (1, 2)):
            with self.subTest(planned=planned, downloaded=downloaded), tempfile.TemporaryDirectory() as tmp, chdir(tmp):
                gh = Service()
                for index in range(1, downloaded + 1):
                    gh.add(index, "completed", "success")
                candidates = gh.pending()
                for item in candidates:
                    directory = Path("verified")
                    if downloaded > 1:
                        directory /= item["tag"]
                    directory.mkdir(parents=True)
                    releases.prepare(gh, item, directory)
                selected = candidates[-planned:]
                env = {"GITHUB_REPOSITORY": gh.repository, "RELEASES": json.dumps(selected)}
                with patch.dict(os.environ, env), patch("sys.argv", ["numbered_release.py", "publish"]), \
                        patch.object(releases, "GitHub", return_value=gh):
                    releases.main()
                self.assertEqual(list(gh.tags), [item["tag"] for item in selected])
                self.assertTrue(all(not record["draft"] for record in gh.records.values()))

    def test_number_a_previously_validated_legacy_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            old = directory / "legacy.zip"
            old.write_bytes(fixture(legacy=True))
            self.assertEqual(assets.assemble(old, "1.12", directory), "12.2")
            with zipfile.ZipFile(directory / "1.12_ghidra_version_12.2.zip") as archive:
                self.assertEqual(archive.read(assets.VERSION), b"1.12\n")
                self.assertEqual(archive.read(assets.MANIFEST), b"release-version=1.12\nghidra-version=12.2\n")

    def test_order_retry_and_installation_payload(self):
        gh = Service()
        first = gh.add(1, "in_progress")
        gh.add(2, "completed", "failure")
        second = gh.add(3, "completed", "success")
        gh.add(4, "completed", "cancelled")
        self.assertEqual(gh.pending(), [])
        gh.add(1, "completed", "success")
        candidates = gh.pending()
        self.assertEqual([(c["tag"], c["sha"]) for c in candidates], [("v1.0", first), ("v1.1", second)])
        with tempfile.TemporaryDirectory() as temp:
            for item in candidates:
                directory = Path(temp) / item["tag"]
                directory.mkdir()
                releases.prepare(gh, item, directory)
                zipped, = directory.glob("*.zip")
                version = item["tag"][1:]
                self.assertEqual(zipped.name, version + "_ghidra_version_12.2.zip")
                with zipfile.ZipFile(io.BytesIO(fixture())) as old, zipfile.ZipFile(zipped) as new:
                    with tarfile.open(zipped.with_suffix(".tar.gz")) as tar:
                        self.assertEqual(set(old.namelist()) | {assets.VERSION}, set(new.namelist()))
                        self.assertEqual([e.filename.rstrip("/") for e in new.infolist()], tar.getnames())
                        self.assertEqual(new.read(assets.VERSION), (version + "\n").encode())
                        self.assertIn(f"release-version={version}\n".encode(), new.read(assets.MANIFEST))
                        for entry in new.infolist():
                            member = tar.getmember(entry.filename.rstrip("/"))
                            if entry.filename == assets.VERSION:
                                self.assertEqual(entry.external_attr, (stat.S_IFREG | 0o644) << 16)
                            else:
                                self.assertEqual(entry.external_attr, old.getinfo(entry.filename).external_attr)
                            self.assertEqual(member.mode, stat.S_IMODE(entry.external_attr >> 16))
                            if entry.is_dir():
                                self.assertTrue(member.isdir())
                                continue
                            self.assertEqual(new.read(entry), tar.extractfile(member).read())
                            if entry.filename not in (assets.VERSION, assets.MANIFEST, assets.SUMS):
                                self.assertEqual(new.read(entry), old.read(entry.filename))
                        for line in new.read(assets.SUMS).decode().splitlines():
                            digest, name = line.split("  ")
                            self.assertEqual(digest, hashlib.sha256(new.read(assets.ROOT + name)).hexdigest())
                for line in (directory / "SHA256SUMS").read_text().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
                if item == candidates[0]:
                    gh.interrupt = zipped.name
                    with self.assertRaisesRegex(ConnectionError, "interrupted upload"):
                        releases.publish(gh, item, directory)
                    self.assertTrue(gh.records[item["tag"]]["draft"])
                    self.assertEqual(gh.pending(), candidates)
                    snapshot = gh.uploads.copy()
                releases.publish(gh, item, directory)
                if item == candidates[0]:
                    self.assertEqual(gh.uploads.count(snapshot[0]), 1)
                    self.assertEqual(gh.pending(), [candidates[1]])
                original = list(gh.uploads)
                releases.publish(gh, item, directory)
                self.assertEqual(gh.uploads, original)
        self.assertEqual(gh.pending(), [])
        self.assertEqual({k: v["sha"] for k, v in gh.tags.items()}, {"v1.0": first, "v1.1": second})
        self.assertEqual(len(gh.uploads), 6)
        for record in gh.records.values():
            self.assertFalse(record["draft"])
            self.assertIn("sha256sum -c SHA256SUMS", record["body"])
            self.assertIn("Install Extensions", record["body"])

    def test_publish_new_draft_while_release_listing_is_stale(self):
        gh = Service()
        sha = gh.add(1, "completed", "success")
        item, = gh.pending()
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            releases.prepare(gh, item, directory)
            with patch.object(gh, "releases", return_value={}):
                releases.publish(gh, item, directory)
        self.assertEqual(gh.tags["v1.0"]["sha"], sha)
        self.assertFalse(gh.records["v1.0"]["draft"])
        self.assertEqual(len(gh.uploads), 3)

    def test_new_major_continues_after_the_previous_series(self):
        gh = Service()
        first = gh.add(1, "completed", "success")
        second = gh.add(2, "completed", "success")
        third = gh.add(3, "completed", "success")
        for index, sha in enumerate((first, second)):
            tag = f"v1.{index}"
            gh.tags[tag] = {"sha": sha, "type": "commit"}
            gh.records[tag] = dict(id=101 + index, tag_name=tag, draft=False, target_commitish=sha, assets=[],
                                   body=releases.source_marker({"tag": tag, "sha": sha}))
        with patch.object(releases, "MAJOR", 2), patch.object(releases, "SERIES", "v2."):
            self.assertEqual([(c["tag"], c["sha"]) for c in gh.pending()], [("v2.0", third)])
        gh.records["v3.0"] = dict(gh.records["v1.1"], tag_name="v3.0")
        with self.assertRaisesRegex(ValueError, "v3.0 is newer than the v1 series"):
            gh.pending()

    def test_new_major_first_finishes_an_interrupted_release(self):
        for published in (0, 1):
            with self.subTest(published=published), tempfile.TemporaryDirectory() as temp:
                gh = Service()
                commits = [gh.add(index, "completed", "success") for index in range(1, published + 2)]
                for item in gh.pending():
                    directory = Path(temp) / item["tag"]
                    directory.mkdir()
                    releases.prepare(gh, item, directory)
                    if item["tag"] == f"v1.{published}":
                        gh.interrupt = "SHA256SUMS"
                        with self.assertRaisesRegex(ConnectionError, "interrupted upload"):
                            releases.publish(gh, item, directory)
                    else:
                        releases.publish(gh, item, directory)
                commits.append(gh.add(published + 2, "completed", "success"))
                with patch.multiple(releases, MAJOR=2, SERIES="v2."):
                    candidates = gh.pending()
                    self.assertEqual([(c["tag"], c["sha"]) for c in candidates],
                                     [(f"v1.{published}", commits[-2]), ("v2.0", commits[-1])])
                    for item in candidates:
                        directory = Path(temp) / item["tag"]
                        if not directory.is_dir():
                            directory.mkdir()
                            releases.prepare(gh, item, directory)
                        releases.publish(gh, item, directory)
                    self.assertEqual(gh.pending(), [])
                self.assertFalse([tag for tag, record in gh.records.items() if record["draft"]])
                self.assertEqual([gh.tags[tag]["sha"] for tag in gh.records], commits)

    def test_merge_without_a_ci_run_does_not_hold_back_later_merges(self):
        gh = Service()
        first = gh.add(1, "completed", "success")
        missing = gh.add(2, "completed", "success")
        late = gh.runs.pop(missing)
        self.assertEqual([c["sha"] for c in gh.pending()], [first])
        third = gh.add(3, "in_progress")
        self.assertEqual([c["sha"] for c in gh.pending()], [first])
        gh.add(3, "completed", "success")
        candidates = gh.pending()
        self.assertEqual([(c["tag"], c["sha"]) for c in candidates], [("v1.0", first), ("v1.1", third)])
        # A run that appears after its number was used does not take another one.
        for item in candidates:
            gh.records[item["tag"]] = dict(tag_name=item["tag"], draft=False, target_commitish=item["sha"],
                                           body=releases.source_marker(item))
            gh.tags[item["tag"]] = {"sha": item["sha"], "type": "commit"}
        gh.runs[missing] = late
        self.assertEqual(gh.pending(), [])

    def test_unfinished_release_without_its_ci_run_is_reported(self):
        gh = Service()
        sha = gh.add(1, "completed", "success")
        gh.add(2, "completed", "success")
        item = gh.pending()[0]
        gh.create_draft(item["tag"], item["sha"], releases.source_marker(item))
        del gh.runs[sha]
        with self.assertRaisesRegex(ValueError, "CI run for the unfinished v1.0 is missing"):
            gh.pending()

    def test_plan_starts_at_activation_merge_and_ignores_topic_commits(self):
        gh = Service()
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            env = {**os.environ, "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                   "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}

            def git(*args):
                return subprocess.check_output(["git", *args], text=True, env=env).strip()

            git("init", "-q", "-b", "main")
            git("commit", "-qm", "historic main", "--allow-empty")
            git("switch", "-qc", "topic")
            workflow = Path(releases.WORKFLOW)
            workflow.parent.mkdir(parents=True)
            workflow.write_text("name: test")
            git("add", releases.WORKFLOW)
            git("commit", "-qm", "enable numbered releases")
            git("switch", "-q", "main")
            git("merge", "-q", "--no-ff", "-m", "activation merge", "topic")
            activation = git("rev-parse", "HEAD")
            ref = gh.add(1, "completed", "success")
            gh.runs[activation] = gh.runs.pop(ref)
            with patch.object(gh, "is_merge", side_effect=lambda sha, parents: len(parents) == 2):
                self.assertEqual([x["sha"] for x in releases.plan(gh)], [activation])

    def test_rerun_selects_same_artifact_as_the_ci_download_step(self):
        gh = releases.GitHub("owner/forge")
        newest = dict(id=27, name=releases.SOURCE, expired=False)
        older = dict(id=19, name=releases.SOURCE, expired=False)
        unrelated = dict(id=30, name="other", expired=False)
        pages = [{"artifacts": [newest, unrelated]}, {"artifacts": [older]}]
        with patch.object(gh, "pages", return_value=pages):
            self.assertEqual(gh.artifact(1), newest)
            newest["expired"] = True
            with self.assertRaisesRegex(ValueError, "expired"):
                gh.artifact(1)

    def test_late_rerun_preserves_reserved_draft_order(self):
        gh = Service()
        gh.add(1, "completed", "failure")
        gh.add(2, "completed", "success")
        item, = gh.pending()
        gh.create_draft(item["tag"], item["sha"], releases.source_marker(item))
        gh.add(1, "completed", "success")
        self.assertEqual(gh.pending(), [item])

    def test_changed_artifact_or_failed_ci_cannot_publish(self):
        gh = Service()
        sha = gh.add(1, "completed", "success")
        item, = gh.pending()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaisesRegex(ValueError, "identity or digest"):
                releases.prepare(gh, {**item, "digest": "sha256:changed"}, directory)
            with patch.object(gh, "download", return_value=b"substitution"), self.assertRaisesRegex(ValueError, "checksum"):
                releases.prepare(gh, item, directory)
            for field, value in (("event", "pull_request"), ("head_branch", "topic"), ("conclusion", "failure"),
                                 ("path", ".github/workflows/other.yml"), ("head_sha", "different")):
                with patch.dict(gh.runs[sha], {field: value}), self.assertRaisesRegex(ValueError, "main CI"):
                    releases.publish(gh, item, directory)
        self.assertFalse(gh.records)

    def test_foreign_tag_and_asset_conflicts_preserve_existing_data(self):
        gh = Service()
        gh.add(1, "completed", "success")
        item, = gh.pending()
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            releases.prepare(gh, item, directory)
            gh.tags["v1.0"] = {"sha": "unrelated", "type": "commit"}
            with self.assertRaisesRegex(ValueError, "already exists"):
                releases.publish(gh, item, directory)
            self.assertFalse(gh.records)
            gh.tags.clear()
            gh.interrupt = "SHA256SUMS"
            with self.assertRaises(ConnectionError):
                releases.publish(gh, item, directory)
            gh.data[1] = b"existing asset"
            with self.assertRaisesRegex(ValueError, "differs"):
                releases.publish(gh, item, directory)
            self.assertTrue(gh.records["v1.0"]["draft"])
            self.assertEqual(gh.data[1], b"existing asset")
            self.assertFalse(gh.tags)


if __name__ == "__main__":
    unittest.main()
