#!/usr/bin/env python3
"""Verify the shipped Java checker and inspect the plugin, JAR and source archives for native files."""
import io
from pathlib import Path
import re
import sys
import zipfile


def inspect(archive, label):
    for item in archive.infolist():
        name = item.filename
        if item.is_dir():
            continue
        with archive.open(item) as entry:
            signature = entry.read(8)
        if (re.search(r'\.(?:c|cc|cpp|h|rs|exe|dll|dylib|jnilib|o|obj|a|lib|so(?:\.[\d.]+)?)$', name, re.I)
                or signature.startswith((b'\x7fELF', b'MZ', b'!<arch>\n'))
                or signature[:4] in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xfe\xed\xfa\xce')):
            raise ValueError(f'native code in release: {label}/{name}')
        if name.lower().endswith(('.jar', '.zip')):
            with zipfile.ZipFile(io.BytesIO(archive.read(item))) as nested:
                inspect(nested, label + '/' + name)


def main():
    with zipfile.ZipFile(Path(sys.argv[1])) as archive:
        inspect(archive, 'extension')
        with zipfile.ZipFile(io.BytesIO(archive.read('GhidraDwarfForge/lib/GhidraDwarfForge.jar'))) as jar:
            for name in ('ghidradwarfforge/validation/StrictDwarfChecker.class',
                         'io/airlift/compress/zstd/ZstdInputStream.class',
                         'META-INF/aircompressor/license.txt', 'META-INF/aircompressor/notice.md'):
                if name not in jar.namelist():
                    raise ValueError(f'missing packaged checker component: {name}')
    print('java-release-contents=PASS')


if __name__ == '__main__':
    main()
