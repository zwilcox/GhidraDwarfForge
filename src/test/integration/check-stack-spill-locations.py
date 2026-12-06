#!/usr/bin/env python3
"""Verify register-to-stack intervals, exact SP expressions and unavailable tails."""

import json
from pathlib import Path
import sys

from register_copy_locations import parameter_locations


artifact, labels_path, target = sys.argv[1:]
labels = json.loads(Path(labels_path).read_text())
incoming, stack_pointer = {"x86_64": (5, 7), "aarch64": (0, 31)}[target]
checked = {}
for function, rows in parameter_locations(artifact, labels).items():
    actual = [(low, high, expression.hex()) for low, high, expression in rows]
    record = labels[function]
    stop = record.get("stack_end", record["end"])
    # Offsets are independently derived from this source-built fixture's width
    # and checked against the observed machine store, not extracted from DWARF.
    offset = -record['width'] if target == 'x86_64' else 16 - record['width']
    assert -64 <= offset <= 63
    memory = bytes([0x92, stack_pointer, offset & 0x7f]).hex()
    expected = [(record["entry"], record["after"], bytes([0x90, incoming]).hex()),
                (record["after"], stop, memory)]
    if stop < record["end"]:
        expected.append((stop, record["end"], bytes([0x90, 0]).hex()))
    assert actual == expected, (function, actual, expected)
    checked[function] = actual
print(json.dumps({"stack_spill_locations": "PASS", "functions": checked}, indent=4))
