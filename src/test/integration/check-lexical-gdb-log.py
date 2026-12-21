#!/usr/bin/env python3
"""Allow only compiler-corroborated QEMU DSO diagnostics, never source comments."""
from collections import Counter
from pathlib import Path
import re
import sys

case, phase, target = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
messages = []
for name in ['compiler', phase]:
    lines = (case / (name + '-gdb.log')).read_text().splitlines()
    warnings = [line for line in lines if re.match(r'\s*(warning:|error:)', line, re.I)]
    if target not in ('x86_64', 'aarch64'):
        raise SystemExit('Unsupported lexical GDB target: ' + target)
    for line in warnings:
        if target != 'aarch64' or not re.fullmatch(
                r'warning: BFD: warning: system-supplied DSO at 0x[0-9a-f]+ '
                r'has a corrupt string table index', line):
            raise SystemExit(f'{name}: unexpected GDB diagnostic: {line}')
    messages.append(Counter(re.sub(r'0x[0-9a-f]+', 'ADDRESS', line) for line in warnings))
if messages[0] != messages[1]:
    raise SystemExit(f'GDB diagnostics differ from compiler reference: {messages}')
print('lexical-gdb-diagnostics=' + phase + ' PASS')
