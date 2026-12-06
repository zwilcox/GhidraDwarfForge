"""Observe one raw Cortex-M profile over QEMU's gdbstub with compiler or Forge symbols.

GDB opens the symbol file with "file", so the sidecar's profile attributes
select GDB's architecture and floating-point calling convention. Instruction
bytes and data still come from the emulated target. The same plan runs against
the compiler's DWARF and the Forge sidecar. Each stop checks the Thumb function
and its address, the source line, the caller, live integer, pointer and
floating-point values, the raw FPU registers that hold the floating-point
arguments, and the value GDB reports when the function returns.
"""
import json
import os
from pathlib import Path
import re
import struct
import traceback

import gdb

plan = json.loads(Path(os.environ['FORGE_CORTEX_PROFILE_PLAN']).read_text())
output = Path(os.environ['FORGE_CORTEX_PROFILE_OUTPUT'])
result = {'status': 'FAIL', 'mode': plan['mode'], 'stops': []}


def value(expression):
    return gdb.parse_and_eval(expression)


def words(address, count):
    return list(struct.unpack('<' + 'I' * count, bytes(gdb.selected_inferior().read_memory(address, 4 * count))))


def function_line_span(lines, name):
    """Lines from a C definition through its closing brace, in either source."""
    definition = re.compile(r'^[A-Za-z_][\w \t*()]*?\b' + re.escape(name) + r'\s*\(')
    start = None
    for index, text in enumerate(lines):
        if start is None and definition.match(text) and not text.rstrip().endswith(';'):
            start = index + 1
            continue
        if start is not None and text.startswith('}'):
            return start, index + 1
    raise AssertionError('no source definition for ' + name)


def check(actual, expected, expression):
    assert not actual.is_optimized_out, expression + ' is unavailable'
    kind = actual.type.strip_typedefs().code
    if isinstance(expected, float):
        assert kind == gdb.TYPE_CODE_FLT, expression + ' is not floating point'
        assert float(actual) == expected, f'{expression}={actual}, expected {expected}'
    else:
        assert kind == gdb.TYPE_CODE_INT, expression + ' is not an integer'
        assert int(actual) == expected, f'{expression}={actual}, expected {expected}'
    return str(actual)


def thumb_stop():
    assert int(value('$xpsr')) & (1 << 24), 'stopped without the Thumb execution state'
    pc = int(value('$pc'))
    assert pc & 1 == 0, 'Thumb pc is odd'
    return pc


try:
    # gdb-multiarch defaults to the GNU/Linux OS ABI, whose ARM prologue
    # unwinder refuses frames below 0x8000. Bare-metal firmware has no OS ABI.
    for command in ('set pagination off', 'set confirm off', 'set auto-load off',
            'set debuginfod enabled off', 'set width 0', 'set osabi none'):
        gdb.execute(command)
    gdb.execute('file ' + json.dumps(plan['symbols']))
    architecture = gdb.selected_inferior().architecture().name()
    assert architecture == plan['architecture'], 'GDB architecture ' + architecture
    result['architecture'] = architecture
    abi = gdb.execute('show arm abi', to_string=True)
    assert '(currently "AAPCS")' in abi, abi
    lines = Path(plan['source']).read_text().splitlines()
    labels = plan['labels']
    result['phase'] = 'offline'
    for function in plan['functions']:
        name, entry = function['name'], function['entry']
        assert int(value('&' + name)) & ~1 == entry, f'{name} is not at {entry:#x}'
        if function['source'] or plan['mode'] == 'forge':
            block = gdb.block_for_pc(entry)
            assert block is not None and block.function is not None and block.function.name == name, \
                f'no {name} function block at {entry:#x}'
        else:
            # GAS's assembler DWARF does not delimit the startup handlers; use the ELF symbol.
            assert gdb.execute('info symbol ' + hex(entry), to_string=True).split()[0] == name, name
        if function['source']:
            line = gdb.find_pc_line(entry)
            assert line.symtab is not None and line.line > 0, 'no source line for ' + name
            assert Path(line.symtab.filename).name == Path(plan['source']).name, line.symtab.filename
    for name in plan['globals']:
        assert int(value('&' + name)) == labels[name], 'global address changed: ' + name

    result['phase'] = 'reset'
    gdb.execute('target remote ' + plan['socket'])
    connected = gdb.selected_inferior().architecture().name()
    assert connected == architecture, 'remote target changed the architecture to ' + connected
    vectors = words(plan['vectorBase'], 2)
    assert vectors == [plan['stackTop'], labels['Reset_Handler'] | 1], f'vector table {vectors}'
    assert thumb_stop() == labels['Reset_Handler'], 'reset did not enter Reset_Handler'
    assert int(value('$sp')) == plan['stackTop'], 'reset did not load the initial stack pointer'
    cpuid, = words(0xe000ed00, 1)
    result['reset'] = {'vectors': vectors, 'cpuid': cpuid,
        'instruction': gdb.selected_frame().architecture().disassemble(labels['Reset_Handler'])[0]}
    assert result['reset']['instruction']['length'] == 2, 'reset entry is not a 16-bit Thumb instruction'

    result['phase'] = 'stops'
    by_name = {function['name']: function for function in plan['functions']}
    for stop in plan['stops']:
        name = stop['function']
        breakpoint = gdb.Breakpoint(name, temporary=True)
        gdb.execute('continue')
        assert not breakpoint.is_valid(), 'breakpoint was not reached: ' + name
        frame = gdb.selected_frame()
        pc = thumb_stop()
        entry, size = by_name[name]['entry'], by_name[name]['size']
        assert frame.name() == name, f'stopped in {frame.name()}, expected {name}'
        assert entry <= pc < entry + size, f'{name} stop {pc:#x} outside its body'
        sal = frame.find_sal()
        assert sal.symtab is not None and Path(sal.symtab.filename).name == Path(plan['source']).name
        first, last = function_line_span(lines, name)
        assert first <= sal.line <= last, f'{name} line {sal.line} outside {first}..{last}'
        caller = frame.older()
        assert caller is not None and caller.name() == 'profile_main', 'caller of ' + name + ' is not profile_main'
        observed = {'function': name, 'pc': pc, 'line': sal.line, 'sourceText': lines[sal.line - 1].strip(),
            'caller': caller.name(), 'instruction': frame.architecture().disassemble(pc)[0], 'values': {},
            'registers': {}}
        for expression, expected in stop['values'].items():
            observed['values'][expression] = check(value(expression), expected, expression)
        for register, expected in stop['registers'].items():
            observed['registers'][register] = check(value(register), expected, register)
        # GDB decodes the return value with the calling convention it selected
        # from the loaded file's ELF flags and build attributes.
        finish = gdb.FinishBreakpoint(frame, internal=True)
        gdb.execute('continue')
        assert finish.return_value is not None, 'no return value after ' + name
        observed['returned'] = check(finish.return_value, stop['returns'], name + ' return value')
        assert gdb.selected_frame().name() == 'profile_main', 'return did not reach profile_main'
        result['stops'].append(observed)
        print('cortex-m-profile-stop=' + name + ' line=' + str(sal.line) + ' ' +
            json.dumps(observed['values']) + ' ' + json.dumps(observed['registers']), flush=True)

    result['phase'] = 'done'
    breakpoint = gdb.Breakpoint('*' + hex(labels['profile_done']), temporary=True)
    gdb.execute('continue')
    assert not breakpoint.is_valid() and thumb_stop() == labels['profile_done'], 'fixture did not finish'
    result['final'] = {expression: check(value(expression), expected, expression)
        for expression, expected in plan['final'].items()}

    if plan.get('mmio'):
        result['phase'] = 'mmio'
        mmio = plan['mmio']
        # "source" takes the rest of the line literally; it does not unquote paths.
        assert Path(mmio['helper']).is_file(), 'missing MMIO helper ' + mmio['helper']
        gdb.execute('source ' + mmio['helper'])
        loaded = gdb.execute('forge-mmio load ' + json.dumps(mmio['profile']) + ' ' + json.dumps(plan['symbols']),
            to_string=True)
        assert 'MMIO profile loaded; no device reads performed.' in loaded, loaded
        snapshot = json.loads(gdb.execute('forge-mmio snapshot cpuid ' + mmio['transport'],
            to_string=True).strip().splitlines()[-1])
        bits = snapshot['views']['register']['bits']
        assert snapshot['raw'] == struct.pack('<I', cpuid).hex() and snapshot['views']['scalar'] == cpuid, snapshot
        assert bits['implementer'] == cpuid >> 24 and bits['partno'] == (cpuid >> 4) & 0xfff, snapshot
        assert bits['architecture'] == (cpuid >> 16) & 0xf and bits['revision'] == cpuid & 0xf, snapshot
        result['mmio'] = snapshot
    result['status'] = 'PASS'
except Exception as error:
    result['error'] = ''.join(traceback.format_exception(error))
    print(result['error'], flush=True)
finally:
    output.write_text(json.dumps(result, indent=4) + '\n')
    print('cortex-m-profile-gdb=' + result['status'], flush=True)
