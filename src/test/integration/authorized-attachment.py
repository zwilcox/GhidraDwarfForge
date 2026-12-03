#!/usr/bin/env python3
"""An authorized helper must reject a different supervisor before opening a transaction."""
import base64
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
        digest = hashlib.sha256(request.read_bytes()).hexdigest()
        encoded_request = base64.b64encode(str(request).encode('utf-8')).decode('ascii')
        if command[0] == '--windows-broker':
            host, broker = command[1:]
            # RunAs has no stdout contract. Confirm the protected JVM starts with the caller's
            # poisoned Java options, then check its transaction refusal and preserved files.
            prefix = [host, '//Nologo', '//E:JScript', broker]
            subprocess.run([*prefix, '--help'], check=True, capture_output=True, timeout=30)
            argv = [*prefix, encoded_request, digest, 'attach', '-']
        else:
            # Match the public Windows launcher across java.exe's native code page.
            selection = (['--request-utf8-base64', encoded_request] if sys.platform == 'win32'
                         else ['--request', str(request)])
            argv = [*command, *selection, '--request-sha256', digest, '--confirm-target-change']
        result = subprocess.run(argv, capture_output=True, timeout=30)
        if result.returncode != 1:
            raise AssertionError(f'unexpected exit {result.returncode}: {result.stderr!r} {result.stdout!r}')
        if command[0] != '--windows-broker':
            reply = json.loads(result.stdout)
            if reply.get('outcome') != 'FAILED' or 'administrator-installed helper' not in reply.get('error', ''):
                raise AssertionError(f'expected authorized supervisor refusal: {reply!r}')
        if before != {p.name: p.read_bytes() for p in root.iterdir()}:
            raise AssertionError('authorized tool refusal changed the selected files or created output')
    print('authorized-attachment=PASS mismatched-helper-rejected=true selected-files-unchanged=true')


if __name__ == '__main__':
    main(sys.argv[1:])
