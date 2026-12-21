"""Make the numbered downloads from the matched extension ZIP that passed main CI."""

import gzip
import hashlib
import io
from pathlib import PurePosixPath
import re
import stat
import tarfile
import zipfile

ROOT = "GhidraDwarfForge/"
VERSION = ROOT + "VERSION"
MANIFEST = ROOT + "RELEASE-MANIFEST.txt"
SUMS = ROOT + "RELEASE-SHA256SUMS"
# Merges to main are released as vMAJOR.N. Raising MAJOR starts a new series after the
# newest earlier release; ReleaseVersion.java and these checks accept any major.
MAJOR = 1
RELEASE_NUMBER = re.compile(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksums(files):
    return "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())).encode()


def payload(archive):
    files = {}
    for entry in archive.infolist():
        path = PurePosixPath(entry.filename)
        expected = str(path) + ("/" if entry.is_dir() else "")
        mode = entry.external_attr >> 16
        if (not entry.filename.startswith(ROOT) or entry.filename != expected or
                ".." in path.parts or "\\" in entry.filename or
                any(ord(c) < 32 or ord(c) == 127 for c in entry.filename) or
                entry.filename in files or
                stat.S_IFMT(mode) != (stat.S_IFDIR if entry.is_dir() else stat.S_IFREG)):
            raise ValueError(f"unexpected extension member {entry.filename!r}")
        files[entry.filename] = archive.read(entry)
    return files


def manifest_sums(files):
    return checksums({k[len(ROOT):]: v for k, v in files.items() if k != SUMS and not k.endswith("/")})


def assemble(source, number, directory):
    if not RELEASE_NUMBER.fullmatch(number):
        raise ValueError(f"invalid release number {number!r}")
    with zipfile.ZipFile(source) as archive:
        files = payload(archive)
        if files[SUMS] != manifest_sums(files):
            raise ValueError("CI extension file checksums disagree")
        manifest = files[MANIFEST].decode("ascii").splitlines()
        version_entries = [row for row in manifest if row.startswith("release-version=")]
        legacy = VERSION in files
        expected = [f"release-version={files[VERSION].decode('ascii').strip()}"] if legacy else []
        if version_entries != expected:
            raise ValueError("CI extension VERSION and release manifest disagree")
        ghidra, = [v.removeprefix("ghidra-version=") for v in manifest if v.startswith("ghidra-version=")]
        properties = files[ROOT + "extension.properties"].decode().splitlines()
        if (not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", ghidra) or
                [v for v in properties if v.startswith("version=")] != [f"version={ghidra}"]):
            raise ValueError("Ghidra compatibility metadata disagrees")
        files[VERSION] = (number + "\n").encode()
        if legacy:
            manifest.remove(expected[0])
        manifest.insert(0, f"release-version={number}")
        files[MANIFEST] = ("\n".join(manifest) + "\n").encode()
        files[SUMS] = manifest_sums(files)
        stem = f"{number}_ghidra_version_{ghidra}"
        zipped = directory / (stem + ".zip")
        tarred = directory / (stem + ".tar.gz")
        with zipfile.ZipFile(zipped, "x") as out:
            for entry in archive.infolist():
                out.writestr(entry, files[entry.filename])
            if not legacy:
                stamp = zipfile.ZipInfo(VERSION)
                stamp.create_system = 3
                stamp.external_attr = (stat.S_IFREG | 0o644) << 16
                out.writestr(stamp, files[VERSION])

    # The tarball uses the exact numbered ZIP's entries and Unix permissions.
    with zipfile.ZipFile(zipped) as packaged, tarred.open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for entry in packaged.infolist():
                    member = tarfile.TarInfo(entry.filename.rstrip("/"))
                    member.mode = stat.S_IMODE(entry.external_attr >> 16)
                    member.type = tarfile.DIRTYPE if entry.is_dir() else tarfile.REGTYPE
                    member.size = entry.file_size
                    tar.addfile(member, io.BytesIO(packaged.read(entry)))
    sums = checksums({path.name: path.read_bytes() for path in (zipped, tarred)})
    (directory / "SHA256SUMS").write_bytes(sums)
    return ghidra
