#!/usr/bin/env python3
"""Inspect the distribution and its embedded archives for Forge's Java runtime and native files."""
import io
from pathlib import Path
import re
import sys
import zipfile


NATIVE_NAME = re.compile(
    r'\.(?:c|cc|cpp|cxx|h|hpp|s|asm|rs|exe|dll|dylib|jnilib|o|obj|a|lib|rlib|so(?:\.[\d.]+)?)$', re.I)
MACH_O = (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xfe\xed\xfa\xce',
    b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca')
REQUIRED = (
    'ghidradwarfforge/GhidraExportCommand.class',
    'ghidradwarfforge/output/HeadlessLogIdentity.class',
    'ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.class',
    'ghidradwarfforge/dwarf/DwarfSidecarExporter.class',
    'ghidradwarfforge/validation/StrictDwarfChecker.class',
    'io/airlift/compress/zstd/ZstdInputStream.class',
    'META-INF/aircompressor/license.txt', 'META-INF/aircompressor/notice.md',
)


def inspect(archive, label):
    for item in archive.infolist():
        name = item.filename
        if item.is_dir():
            continue
        if ('ghidradwarfforge/supervisor/' in name or
                re.search(r'(?:^|/)ghidradwarfforge/output/(?:Attachment|BuildId|ValidatorSupervisor)', name)):
            raise ValueError(f'retired debugger installation component in release: {label}/{name}')
        with archive.open(item) as entry:
            header = entry.read(8)
        # A big-endian universal Mach-O header shares magic with a JVM class.
        # The final two bytes here are the classfile major version for Java.
        shared_magic = header.startswith(b'\xca\xfe\xba\xbe')
        java_class = (name.endswith('.class') and shared_magic and len(header) == 8
            and 45 <= int.from_bytes(header[6:8], 'big') <= 69)  # JDK 25
        if (NATIVE_NAME.search(name) or header.startswith((b'\x7fELF', b'MZ', b'!<arch>\n', *MACH_O))
                or (shared_magic and not java_class)):
            raise ValueError(f'native code in release: {label}/{name}')
        if name.lower().endswith(('.ps1', '.psm1')) and re.search(
                rb'\[\s*(?:System\.Runtime\.InteropServices\.)?(?:DllImport|LibraryImport)(?:Attribute)?\s*\(',
                archive.read(item), re.I):
            raise ValueError(f'inline native interop in release launcher: {label}/{name}')
        if re.search(r'(?:^|/)ghidradwarfforge/output/(?:ExportArtifactHashBinding|FixtureArtifactPairPublisher|'
                     r'ArtifactPairPublisher\$(?:StagedWriter|PublishHook))(?:[.$]|$)', name):
            raise ValueError(f'test publication component in release: {label}/{name}')
        if name.endswith('.class') and not java_class:
            raise ValueError(f'invalid packaged JVM class: {label}/{name}')
        if header.startswith(b'PK\x03\x04') or name.lower().endswith(('.jar', '.zip')):
            with zipfile.ZipFile(io.BytesIO(archive.read(item))) as nested:
                inspect(nested, label + '/' + name)


def verify(path):
    with zipfile.ZipFile(path) as archive:
        inspect(archive, 'extension')
        with zipfile.ZipFile(io.BytesIO(archive.read('GhidraDwarfForge/lib/GhidraDwarfForge.jar'))) as jar:
            for name in REQUIRED:
                if name not in jar.namelist():
                    raise ValueError(f'missing packaged Java runtime component: {name}')


if __name__ == '__main__':
    verify(Path(sys.argv[1]))
    print('java-release-contents=PASS')
