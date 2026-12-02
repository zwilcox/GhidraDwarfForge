#!/usr/bin/env python3
"""Verify exact incoming/copy intervals against independent compiler labels."""

import json
from pathlib import Path
import sys

from register_copy_locations import register_locations


artifact, labels_path, target = sys.argv[1:]
labels = json.loads(Path(labels_path).read_text())
incoming, *default_backups = {"x86_64": (5, 10, 11), "aarch64": (0, 9, 10)}[target]
checked = register_locations(artifact, labels)
for function, actual in checked.items():
    record = labels[function]
    backup, second = record.get("backupRegisters", default_backups)
    stop = record.get("callStop", record["unavailable"])
    expected = [(record["entry"], record["after"], incoming),
                (record["after"], record["tail"], backup),
                (record["tail"], stop, second)]
    if "tail3" in record:
        expected[-1] = (record["tail"], record["tail3"], second)
        expected += [(record["tail3"], record["tail4"], backup),
                     (record["tail4"], stop, second)]
    if "backupRegisters" in record:
        assert actual[0][0] == record['entry'] and actual[-1][1] == stop
        assert all(a[1] == b[0] for a, b in zip(actual, actual[1:])), actual
        assert all(register in (incoming, backup, second) for low, high, register in actual)
        for marker, register in [('entry', incoming), ('after', backup), ('tail', second), ('tail3', backup), ('tail4', second)]:
            assert [r for low, high, r in actual if low <= record[marker] < high] == ([register] if record[marker] < stop else [])
    else:
        assert actual == expected, (function, actual, expected)
print(json.dumps({"second_register_copy_locations": "PASS", "functions": checked}, indent=4))
