"""Retain compiler fixtures for replay by the measured Java reader smoke test."""
import hashlib
import json
import re


def fixture(results, image, mode, diagnostic):
    # Each independent compiler/LLVM run writes into a fresh child of its results directory.
    return {'case': image.name + ':' + mode, 'file': image.relative_to(results.resolve()).as_posix(),
        'sha256': hashlib.sha256(image.read_bytes()).hexdigest(), 'mode': mode,
        'diagnostic': None if diagnostic is None else re.escape(diagnostic)}


def save(results, cases):
    (results / 'results.json').write_text(json.dumps(cases, indent=2) + '\n', encoding='utf-8')
