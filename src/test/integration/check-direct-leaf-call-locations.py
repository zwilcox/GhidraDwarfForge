#!/usr/bin/env python3
"""Verify exact incoming/copy intervals against independently checked call/restore boundaries."""

import json
from pathlib import Path
import sys

from register_copy_locations import register_locations


artifact, labels_path, target = sys.argv[1:]
labels = json.loads(Path(labels_path).read_text())
incoming, backup = {"x86_64": (5, 3), "aarch64": (0, 19)}[target]
checked = {}
for function, actual in register_locations(artifact, labels, calling_convention=None).items():
    record = labels[function]
    if "callReturn" in record:
        # The callee overwrites the incoming register, so its location ends one
        # byte before the return address, where a suspended caller is looked up.
        expected = [(record["entry"], record["callReturn"] - 1, incoming)]
    else:
        stop = record.get("unavailable", record["end"])
        expected = [(record["entry"], record["after"], incoming),
                    (record["after"], stop, backup)]
    assert actual == expected, (function, actual, expected)
    checked[function] = actual
print(json.dumps({"direct_leaf_call_locations": "PASS", "functions": checked}, indent=4))
