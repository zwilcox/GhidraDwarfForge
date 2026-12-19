"""Record what GDB says about the zero-length fixture types, from compiler or exported DWARF."""
import gdb
import json
import os
from pathlib import Path

case = Path(os.environ['ZERO_LENGTH_CASE'])
variant = os.environ['ZERO_LENGTH_VARIANT']
gdb.execute('file ' + str(case / 'zero.input'))
gdb.execute('symbol-file ' + str(case / ('zero.reference' if variant == 'compiler' else 'zero.dbg')))
COMMANDS = (
    'ptype opaque_handle', 'print sizeof(*opaque_handle)', 'print opaque_handle + 1',
    'whatis aliased_handle', 'ptype aliased_handle', 'print aliased_handle + 1', 'ptype struct placeholder',
    'ptype current_packet', 'print sizeof(*current_packet)', 'print sizeof(current_packet->data)',
    'print current_packet + 1', 'whatis current_packet->data')
answers = {}
for command in COMMANDS:
    try:
        answers[command] = gdb.execute(command, to_string=True).strip()
    except gdb.error as error:
        answers[command] = 'error: ' + str(error)
# Each global is still zero before the program runs, so the pointer values are the type sizes.
(case / (variant + '-gdb.json')).write_text(json.dumps(answers, indent=4) + '\n')
print('zero-length-types-gdb=' + variant + ' PASS')
