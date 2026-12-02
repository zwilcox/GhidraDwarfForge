#!/usr/bin/env python3
"""An authorized helper must reject a different supervisor before opening a transaction."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main(command):
    if not command:
        raise ValueError('supply the installed authorized attachment entry point')
    with tempfile.TemporaryDirectory(prefix='forge authorized λ ') as temporary:
        root = Path(temporary).resolve()
        paths = {role: str(root / role) for role in (
            'target', 'sidecar', 'source', 'exportReport', 'originalBackup', 'validationEvidence',
            'receipt', 'recoveryReceipt', 'restoreImage', 'recoveryInvocation')}
        for role in ('target', 'sidecar', 'source', 'exportReport'):
            Path(paths[role]).write_text(role, encoding='utf-8')
        helper = root / 'selected.jar'
        helper.write_bytes(b'an inert file with a different digest')
        request = root / 'request.json'
        request.write_text(json.dumps(dict(schemaVersion=1, operation='ATTACH', paths=paths,
                                           validatorTools={'helper': str(helper)})), encoding='utf-8')
        before = {p.name: p.read_bytes() for p in root.iterdir()}
        result = subprocess.run([*command, '--request', str(request), '--request-sha256',
                                 hashlib.sha256(request.read_bytes()).hexdigest(), '--confirm-target-change'],
                                capture_output=True, timeout=30)
        if result.returncode != 1:
            raise AssertionError(f'unexpected exit {result.returncode}: {result.stderr!r} {result.stdout!r}')
        reply = json.loads(result.stdout)
        if reply.get('outcome') != 'FAILED' or 'administrator-installed helper' not in reply.get('error', ''):
            raise AssertionError(f'expected authorized supervisor refusal: {reply!r}')
        if before != {p.name: p.read_bytes() for p in root.iterdir()}:
            raise AssertionError('authorized tool refusal changed the selected files or created output')
    print('authorized-attachment=PASS mismatched-helper-rejected=true selected-files-unchanged=true')


if __name__ == '__main__':
    main(sys.argv[1:])
