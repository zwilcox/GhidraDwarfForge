"""Observe one RISC-V profile under QEMU user mode with compiler or Forge symbols.

The same expectations run against the compiler's DWARF and Forge's sidecar.
Each stop checks the recovered function, its source line, live integer,
floating-point and pointer-derived values, and globals written by callees.
"""
import json
import os
from pathlib import Path
import re
import traceback

import gdb

plan = json.loads(Path(os.environ['FORGE_RV_PLAN']).read_text())
output = Path(os.environ['FORGE_RV_OUTPUT'])
result = {'status': 'FAIL', 'mode': plan['mode'], 'stops': []}


def value(expression):
    return gdb.parse_and_eval(expression)


def source_lines(path):
    return Path(path).read_text().splitlines()


def function_line_span(lines, name):
    """Lines from a definition through its closing brace in either source."""
    definition = re.compile(r'^[A-Za-z_][\w \t*]*\b' + re.escape(name) + r'\s*\(')
    start = None
    for index, text in enumerate(lines):
        if start is None and definition.match(text) and not text.rstrip().endswith(';'):
            start = index + 1
            continue
        if start is not None and text.startswith('}'):
            return start, index + 1
    raise AssertionError('no source definition for ' + name)


try:
    for command in ('set pagination off', 'set confirm off', 'set auto-solib-add off',
            'set debuginfod enabled off', 'set width 0'):
        gdb.execute(command)
    gdb.execute('file ' + json.dumps(plan['original']))
    gdb.execute('symbol-file ' + json.dumps(plan['symbols']))
    lines = source_lines(plan['source'])
    labels = plan['labels']
    result['phase'] = 'offline'
    for name in plan['functions']:
        address = int(value('&' + name))
        assert address == labels[name], f'{name} at {address:#x}, expected {labels[name]:#x}'
        line = gdb.find_pc_line(address)
        assert line.symtab is not None and line.line > 0, 'no source line for ' + name
        assert Path(line.symtab.filename).name == Path(plan['source']).name, line.symtab.filename
    for name in plan['globals']:
        assert int(value('&' + name)) == labels[name], 'global address changed: ' + name

    result['phase'] = 'runtime'
    gdb.execute('target remote ' + plan['socket'])
    for stop in plan['stops']:
        name = stop['function']
        breakpoint = gdb.Breakpoint(name, temporary=True)
        gdb.execute('continue')
        assert not breakpoint.is_valid(), 'breakpoint was not reached: ' + name
        frame = gdb.selected_frame()
        pc = int(frame.pc())
        entry = int(value('&' + name))
        bias = entry - labels[name]
        assert frame.name() == name, f'stopped in {frame.name()}, expected {name}'
        assert entry <= pc < entry + stop['size'], f'{name} stop {pc:#x} outside body'
        sal = frame.find_sal()
        assert sal.symtab is not None and Path(sal.symtab.filename).name == Path(plan['source']).name
        first, last = function_line_span(lines, name)
        assert first <= sal.line <= last, f'{name} line {sal.line} outside {first}..{last}'
        # GDB unwinds through the original's frame records or its RISC-V
        # prologue analyzer; the caller must still resolve to recovered main.
        caller = frame.older()
        assert caller is not None and caller.name() == 'main', 'caller of ' + name + ' did not resolve to main'
        observed = {'function': name, 'pc': pc, 'bias': bias, 'line': sal.line, 'caller': caller.name(),
            'sourceText': lines[sal.line - 1].strip(), 'values': {}}
        for expression, expected in stop['values'].items():
            actual = value(expression)
            assert not actual.is_optimized_out, expression + ' is unavailable'
            kind = actual.type.strip_typedefs().code
            if isinstance(expected, float):
                assert kind == gdb.TYPE_CODE_FLT, expression + ' is not floating point'
                assert float(actual) == expected, f'{expression}={actual}, expected {expected}'
            else:
                assert kind == gdb.TYPE_CODE_INT, expression + ' is not an integer'
                assert int(actual) == expected, f'{expression}={actual}, expected {expected}'
            observed['values'][expression] = str(actual)
        observed['registers'] = {register: str(value('$' + register))
            for register in stop.get('registers', [])}
        result['stops'].append(observed)
        print('riscv-profile-stop=' + name + ' line=' + str(sal.line) + ' ' +
            json.dumps(observed['values']), flush=True)
    gdb.execute('continue')
    exit_code = int(value('$_exitcode'))
    assert exit_code == 0, 'fixture self-check exited ' + str(exit_code)
    result['exitCode'] = exit_code
    result['status'] = 'PASS'
except Exception as error:
    result['error'] = ''.join(traceback.format_exception(error))
    print(result['error'], flush=True)
finally:
    output.write_text(json.dumps(result, indent=4) + '\n')
    print('riscv-profile-gdb=' + result['status'], flush=True)
