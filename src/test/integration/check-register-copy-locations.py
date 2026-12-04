#!/usr/bin/env python3
"""Verify exact incoming/copy intervals against independent compiler labels."""

import json
from pathlib import Path
import sys

from register_copy_locations import register_locations


artifact, labels_path, target = sys.argv[1:]
labels = json.loads(Path(labels_path).read_text())
incoming, backup = {"x86_64": (5, 0), "aarch64": (0, 1)}[target]
checked = register_locations(artifact, labels)
for function, actual in checked.items():
    record = labels[function]
    stop = record.get("unavailable", record["end"])
    expected = [(record["entry"], record["after"], incoming),
                (record["after"], stop, backup)]
    assert actual == expected, (function, actual, expected)
print(json.dumps({"register_copy_locations": "PASS", "functions": checked}, indent=4))
