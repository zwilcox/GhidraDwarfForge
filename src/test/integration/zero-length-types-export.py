#!/usr/bin/env python3
"""Export a never-defined structure and a zero-length array without inventing a size for either."""
import argparse
import json
from pathlib import Path
import tempfile
from urllib.parse import unquote, urlsplit

from fixture_modules import load_module as load

source = Path(__file__).resolve().parent
repository = source.parents[2]

support = load('zero_support', source.parent / 'performance/export-benchmark.py')
facts = load('zero_facts', source / 'dynamic-composite-storage-check.py')

# GDB's answers from GCC's DWARF. The exported DWARF must give the same ones.
EXPECTED = {
    'ptype opaque_handle': 'type = struct placeholder {\n    <incomplete type>\n} *',
    'print sizeof(*opaque_handle)': '$1 = 0',
    'print opaque_handle + 1': 'error: Cannot perform pointer math on incomplete type "placeholder", '
        'try casting to a known type, or void *.',
    'whatis aliased_handle': 'type = placeholder_t *',
    'ptype aliased_handle': 'type = struct placeholder {\n    <incomplete type>\n} *',
    'print aliased_handle + 1': 'error: Cannot perform pointer math on incomplete type "placeholder", '
        'try casting to a known type, or void *.',
    'ptype struct placeholder': 'error: No struct type named placeholder.',
    'ptype current_packet': 'type = struct packet {\n    int count;\n    char data[0];\n} *',
    'print sizeof(*current_packet)': '$2 = 4',
    'print sizeof(current_packet->data)': '$3 = 0',
    'print current_packet + 1': '$4 = (struct packet *) 0x4',
    'whatis current_packet->data': 'type = char [0]',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ghidra', type=Path)
    parser.add_argument('--role', choices=('exec', 'pie'), default='exec')
    args = parser.parse_args()
    ghidra = args.ghidra.resolve(strict=True)
    module = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
    root = repository / 'build/test-results/zero-length-types'
    root.mkdir(parents=True, exist_ok=True)
    case = Path(tempfile.mkdtemp(prefix=args.role + '.', dir=root))
    print(case, flush=True)

    def write(name, value):
        (case / name).write_text(json.dumps(value, indent=4) + '\n')

    def run(name, argv, clean=True):
        support.run(argv, case / (name + '.log'), timeout=240)
        if clean:
            support.require_clean(case / (name + '.log'))

    fixture = source.parent / 'fixtures/zero-length-types.c'
    protected = [source / 'fixture_modules.py', fixture, Path(__file__), source / 'zero-length-types-gdb.py',
        source / 'zero-length-types-gdb.sh', source / 'ghidra_scripts/PrepareZeroLengthTypes.java',
        source / 'check-dwarfdump.py', source / 'elf-layout-gdb-oracle.sh', source / 'dynamic-composite-storage-check.py',
        source / 'dynamic-parameter-storage-check.py', source.parent / 'performance/export-benchmark.py']
    protected += [path for path in module.rglob('*') if path.is_file()]
    reference, binary, output = [case / ('zero.' + suffix) for suffix in ('reference', 'input', 'dbg')]
    flags = ['-fno-pie', '-no-pie'] if args.role == 'exec' else ['-fPIE', '-pie']
    run('compile', ['gcc', '-O0', '-g', '-gdwarf-5', '-gno-variable-location-views', *flags, fixture, '-o', reference])
    run('strip', ['objcopy', '--strip-debug', reference, binary])
    run('execute', [reference])
    protected += [reference, binary]
    before = {str(path): support.digest(path) for path in protected}
    write('protected-before.json', before)
    project = case / 'project'
    project.mkdir()
    run('import', [ghidra / 'support/analyzeHeadless', project, 'Zero', '-import', binary,
        '-analysisTimeoutPerFile', '120', '-scriptPath', source / 'ghidra_scripts',
        '-postScript', 'PrepareZeroLengthTypes.java', 'curate', case / 'curated.json'], clean=False)
    assert 'REPORT: Analysis succeeded' in (case / 'import.log').read_text()
    curated = json.loads((case / 'curated.json').read_text())
    assert Path(unquote(urlsplit(curated['origin']).path)).resolve() == (module / 'lib/GhidraDwarfForge.jar').resolve()
    run('export', [ghidra / 'support/analyzeHeadless', project, 'Zero', '-process', binary.name,
        '-readOnly', '-noanalysis', '-scriptPath', source / 'ghidra_scripts', '-postScript',
        'PrepareZeroLengthTypes.java', 'observe', case / 'observed.json',
        '-postScript', 'GhidraDwarfForge.java', '--export', '--output=' + str(output)], clean=False)
    text = (case / 'export.log').read_text()
    assert 'GhidraDwarfForge symbol export PASS' in text
    observed = json.loads((case / 'observed.json').read_text())
    assert observed['globals'] == curated['globals'], (observed, curated)
    report, = [json.JSONDecoder().raw_decode(line.split('GhidraDwarfForge report: ', 1)[1])[0]
        for line in text.splitlines() if 'GhidraDwarfForge report: {' in line]
    assert not report['failedFunctions'] and report['failure'] is None
    write('report.json', report)
    for variant, artifact in [('compiler', reference), ('forge', output)]:
        run(variant + '-info', ['readelf', '--debug-dump=info', artifact])
        run(variant + '-llvm', ['llvm-dwarfdump', '--verify', artifact])
        assert 'No errors.' in (case / (variant + '-llvm.log')).read_text()
    run('forge-strict', ['python3', source / 'check-dwarfdump.py', output, case / 'forge-strict-checks.log',
        '--original', binary])
    run('gdb-driver', ['bash', source / 'zero-length-types-gdb.sh', repository, case])
    answers = {variant: json.loads((case / (variant + '-gdb.json')).read_text()) for variant in ('compiler', 'forge')}
    assert answers['compiler'] == EXPECTED, answers['compiler']
    assert answers['forge'] == EXPECTED, {command: answer for command, answer in answers['forge'].items()
        if answer != EXPECTED[command]}
    dies = facts.die_records((case / 'forge-info.log').read_text())
    write('raw-dies.json', dies)

    def named(tag, name):
        rows = [die for die in dies if die['tag'] == tag and facts.facts.die_name(die) == name]
        assert len(rows) == 1, (tag, name, rows)
        return rows[0]

    def referenced(die):
        offset = int(die['attrs']['DW_AT_type'].strip('<>').removeprefix('0x'), 16)
        row, = [row for row in dies if row['offset'] == offset]
        return row

    # As GCC writes them: a declaration without a size or members, and an array of no elements without a size.
    placeholder = named('DW_TAG_structure_type', 'placeholder')
    assert 'DW_AT_declaration' in placeholder['attrs'] and 'DW_AT_byte_size' not in placeholder['attrs'], placeholder
    assert not facts.children(dies, dies.index(placeholder)), placeholder
    packet = named('DW_TAG_structure_type', 'packet')
    assert int(packet['attrs']['DW_AT_byte_size'], 0) == 4 and 'DW_AT_declaration' not in packet['attrs'], packet
    member, = [row for row in facts.children(dies, dies.index(packet)) if facts.facts.die_name(row) == 'data']
    array = referenced(member)
    assert array['tag'] == 'DW_TAG_array_type' and 'DW_AT_byte_size' not in array['attrs'], array
    subrange, = [row for row in facts.children(dies, dies.index(array)) if row['tag'] == 'DW_TAG_subrange_type']
    assert int(subrange['attrs']['DW_AT_count'], 0) == 0, subrange
    after = {name: support.digest(Path(name)) for name in before}
    write('protected-after.json', after)
    assert before == after
    write('result.json', {'status': 'PASS', 'role': args.role, 'gdb': answers['forge'],
        'jarSha256': support.digest(module / 'lib/GhidraDwarfForge.jar')})
    print('zero-length-types-export=PASS ' + str(case), flush=True)


if __name__ == '__main__':
    main()
