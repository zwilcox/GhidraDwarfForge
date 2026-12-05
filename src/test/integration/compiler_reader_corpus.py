"""Retain compiler fixtures for replay by the measured Java reader smoke test."""
import hashlib
import json
import re
import subprocess
from pathlib import Path


def fixture(results, image, mode, diagnostic):
    # Each independent compiler/LLVM run writes into a fresh child of its results directory.
    return {'case': image.name + ':' + mode, 'file': image.relative_to(results.resolve()).as_posix(),
        'sha256': hashlib.sha256(image.read_bytes()).hexdigest(), 'mode': mode,
        'diagnostic': None if diagnostic is None else re.escape(diagnostic)}


def save(results, cases):
    (results / 'results.json').write_text(json.dumps(cases, indent=2) + '\n', encoding='utf-8')


def grouped_type_objects(work):
    source = Path(__file__).resolve().parents[1] / 'fixtures' / 'grouped-type-units.cpp'
    for version in (4, 5):
        obj = work / f'grouped-types-v{version}.o'
        linked = obj.with_suffix('')
        subprocess.run(['g++', '-O0', f'-gdwarf-{version}', '-fdebug-types-section', '-c', source, '-o', obj],
            check=True, timeout=45)
        subprocess.run(['g++', '-no-pie', obj, '-o', linked], check=True, timeout=45)
        yield version, obj, linked


def duplicate_group_member_names(work):
    # Each member contains a complete DWARF 4 CU using the one global abbreviation table.
    assembly = '.section .debug_abbrev,"",@progbits\n.byte 1,0x11,0,0,0,0\n'
    for index in (1, 2):
        assembly += f'.section .debug_info,"G",@progbits,ambiguous,comdat,unique,{index}\n'
        assembly += '.long 8\n.short 4\n.long 0\n.byte 8,1\n'
    obj = work / 'ambiguous-group.o'
    subprocess.run(['as', '--64', '-o', obj], input=assembly, text=True, check=True, timeout=45)
    return obj
