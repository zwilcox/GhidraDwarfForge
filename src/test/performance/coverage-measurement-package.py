#!/usr/bin/env python3
"""Verify installed performance packages and audit their production class and source changes."""
import hashlib
import json
import re
from pathlib import Path
import zipfile


def digest(value):
    return hashlib.sha256(value).hexdigest()


def packed(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        assert len(names) == len(set(names)), 'duplicate archive member'
        return {name: archive.read(name) for name in names if not name.endswith('/')}


def manifest(module):
    result = {}
    for line in (module / 'RELEASE-SHA256SUMS').read_text(encoding='utf-8').splitlines():
        expected, name = line.split('  ', 1)
        path = (module / name).resolve(strict=True)
        assert path.is_relative_to(module.resolve()) and name not in result, name
        actual = digest(path.read_bytes())
        assert actual == expected, 'release manifest mismatch: ' + name
        result[name] = actual
    actual_names = {p.relative_to(module).as_posix() for p in module.rglob('*') if p.is_file()}
    assert actual_names == result.keys() | {'RELEASE-SHA256SUMS'}, 'unmanifested module files'
    return result


def codec_classes(packages, checksum):
    if checksum is None:
        return {}
    assert re.fullmatch(r'[0-9a-f]{64}', checksum), 'invalid checker codec digest'
    jar = packages / ('codec-' + checksum + '.jar')
    assert digest(jar.read_bytes()) == checksum, 'checker codec digest mismatch'
    # The two package levels and Hadoop exclusion match the Gradle JAR task.
    classes = {name: value for name, value in packed(jar).items()
        if re.fullmatch(r'io/airlift/compress/(?:zstd/)?[^/]+\.class', name)
        and 'Hadoop' not in Path(name).name}
    assert classes, 'empty checker codec'
    return classes


def inventory(module, class_major=65, codec=None):
    classes = {name: value for name, value in packed(module / 'lib/GhidraDwarfForge.jar').items()
        if name.endswith('.class')}
    sources = {name.removeprefix('src/main/java/'): value
        for name, value in packed(module / 'lib/GhidraDwarfForge-src.zip').items()
        if name.startswith('src/main/java/') and name.endswith('.java')}
    shaded = {name: classes.pop(name) for name in list(classes) if name.startswith('io/airlift/compress/')}
    assert shaded == (codec or {}), 'shipped checker codec differs from the pinned class set'
    assert classes and sources
    for name, value in classes.items():
        assert value[:4] == b'\xca\xfe\xba\xbe' and int.from_bytes(value[6:8], 'big') == class_major, name
        assert source_for(name) in sources, 'class has no corresponding source: ' + name
    return classes, sources


def source_for(class_name):
    return class_name.removesuffix('.class').split('$', 1)[0] + '.java'


def require_java_producer(module, files):
    native_names = ('dwarf.dll', 'dwarfp.dll', 'libdwarf', 'libdwarfp')
    assert not any(Path(name).name.lower().startswith(native_names) for name in files), 'native DWARF library in package'
    with zipfile.ZipFile(module / 'lib/GhidraDwarfForge.jar') as jar:
        classes = set(jar.namelist())
    assert 'ghidradwarfforge/dwarf/DwarfCompilationUnit.class' in classes, 'Java DWARF writer missing'
    assert not any(name.startswith(('ghidradwarfforge/nativeapi/LibDwarf',
        'ghidradwarfforge/nativeapi/DwarfNativeTypes')) for name in classes), 'native DWARF binding in package'


def installed_production(packages, installations, expected_commits):
    """Bind each installed module to the release from its recorded production CI run."""
    receipts = json.loads((packages / 'receipts.json').read_text(encoding='utf-8'))
    assert expected_commits['baseline'] != expected_commits['candidate'], 'select distinct production revisions'
    result = {}
    for role, ghidra in installations.items():
        receipt = receipts[role]
        assert expected_commits[role] == receipt['requestedSha'] == receipt['run']['head_sha']
        artifact = packages / (role + '.zip')
        archive_hash = digest(artifact.read_bytes())
        assert archive_hash == receipt['verifiedArchiveSha256']
        assert 'sha256:' + archive_hash == receipt['artifact']['digest']
        release, = (packages / role).glob('*.zip')
        with zipfile.ZipFile(artifact) as download:
            with download.open(release.name) as stream:
                assert hashlib.file_digest(stream, 'sha256').hexdigest() == digest(release.read_bytes())
        module = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
        with zipfile.ZipFile(release) as extension:
            assert extension.read('GhidraDwarfForge/RELEASE-SHA256SUMS') == (module / 'RELEASE-SHA256SUMS').read_bytes()
        assert 'version=12.2' in (module / 'extension.properties').read_text().splitlines()
        files = manifest(module)
        require_java_producer(module, files)
        result[role] = {'commit': receipt['requestedSha'], 'runId': receipt['run']['id'],
            'artifactSha256': archive_hash, 'installedFiles': files}
    return result


def audit_classes(baseline_classes, candidate_classes, baseline_sources, candidate_sources, class_major=65):
    changed_sources = {name for name in baseline_sources.keys() | candidate_sources.keys()
        if baseline_sources.get(name) != candidate_sources.get(name)}
    changed = sorted(name for name in baseline_classes.keys() & candidate_classes.keys()
        if baseline_classes[name] != candidate_classes[name])
    added = sorted(candidate_classes.keys() - baseline_classes.keys())
    removed = sorted(baseline_classes.keys() - candidate_classes.keys())
    for name in changed + added + removed:
        assert source_for(name) in changed_sources, 'unexplained bytecode drift: ' + name
    return {'changed': changed, 'added': added, 'removed': removed,
        'unchangedShared': len(baseline_classes.keys() & candidate_classes.keys()) - len(changed),
        'classMajor': class_major, 'changedSources': {name: {
            'baselineSha256': digest(baseline_sources[name]) if name in baseline_sources else None,
            'candidateSha256': digest(candidate_sources[name]) if name in candidate_sources else None}
            for name in sorted(changed_sources)},
        'scope': 'Whole revision comparison. Every first-party bytecode delta '
            'has a changed source root; all classes from unchanged source must be byte-identical.'}


def audit(baseline, candidate, class_major=65, *, baseline_codec=None, candidate_codec=None):
    old_classes, old_sources = inventory(baseline, class_major, baseline_codec)
    new_classes, new_sources = inventory(candidate, class_major, candidate_codec)
    result = audit_classes(old_classes, new_classes, old_sources, new_sources, class_major)
    # Record native differences rather than incorrectly attributing independent
    # production rebuild effects solely to coverage Java code.
    old_manifest, new_manifest = manifest(baseline), manifest(candidate)
    result['nativeFiles'] = {name: {'baselineSha256': old_manifest.get(name),
        'candidateSha256': new_manifest.get(name)}
        for name in sorted(old_manifest.keys() | new_manifest.keys()) if name.startswith('os/')}
    return result
