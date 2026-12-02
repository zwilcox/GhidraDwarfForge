"""Check section-relative function ranges in real compiler objects and controlled assembler inputs."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jar', type=Path, required=True)
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run.', dir=args.results)).resolve()
    checker = ['java', '-cp', args.jar.resolve(strict=True), 'ghidradwarfforge.validation.StrictDwarfChecker', '--verify-original']
    clang = shutil.which('clang') or shutil.which('clang-18') or shutil.which('clang-16')
    llvm = shutil.which('llvm-dwarfdump') or shutil.which('llvm-dwarfdump-18')
    if not (clang and llvm):
        raise RuntimeError('Clang and llvm-dwarfdump are required')

    def check(command, log, error=None):
        result = subprocess.run(command, capture_output=True, text=True, cwd=work, timeout=45)
        output = result.stdout + result.stderr
        (work / log).write_text(output)
        if error is None:
            assert result.returncode == 0, (log, output)
        else:
            assert result.returncode == 1 and error in output, (log, output)

    (work / 'funcs.c').write_text(
        '__attribute__((noinline)) int first(int a) { return a + 1; }\n'
        '__attribute__((noinline)) int second(int a) { return a + 2; }\n')
    count = 0
    for bits in (32, 64):
        for cc in ('gcc', clang):
            for version in (4, 5):
                for split in (False, True):
                    name = f'{Path(cc).name}-{bits}-v{version}-split{int(split)}'
                    image = work / (name + '.o')
                    flags = ['-ffunction-sections'] if split else []
                    check([cc, '-O0', f'-gdwarf-{version}', f'-m{bits}', '-fno-pic', *flags,
                        '-c', 'funcs.c', '-o', image], name + '.build')
                    before = hashlib.sha256(image.read_bytes()).digest()
                    check([llvm, '--verify', '--debug-info', '--debug-line', image], name + '.llvm')
                    check([*checker, image], name + '.java')
                    assert hashlib.sha256(image.read_bytes()).digest() == before
                    count += 1

        # A large sibling section must never cover a range outside the short section.
        # Two functions in the same section can touch or overlap independently of DIE order.
        word = '.quad' if bits == 64 else '.long'
        for case, start, length, error in (
                ('separate', 'long_section', 3, None), ('touch', 'short_section+2', 2, None),
                ('overlap', 'short_section+1', 2, 'overlapping sibling'),
                ('oversize', 'short_section+2', 3, 'outside a valid')):
            name = f'asm-{bits}-{case}'
            source = work / (name + '.s')
            source.write_text(f'''.section .text.short,"ax",@progbits
short_section: .fill 4,1,0x90
.section .text.long,"ax",@progbits
long_section: .fill 32,1,0x90
.section .debug_abbrev,"",@progbits
.byte 1,0x11,1,3,8,0,0
.byte 2,0x2e,0,0x11,1,0x12,0x0b,0,0,0
.section .debug_info,"",@progbits
.long end_unit-header
header: .short 4
.long 0
.byte {bits // 8},1
.asciz "range.c"
.byte 2
{word} short_section
.byte 2,2
{word} {start}
.byte {length},0
end_unit:
''')
            image = work / (name + '.o')
            check(['as', f'--{bits}', '-o', image, source], name + '.build')
            check([*checker, image], name + '.java', error)
            if case != 'oversize':
                check([llvm, '--verify', '--debug-info', image], name + '.llvm', 'overlapping' if error else None)
            count += 1
    print(f'relocatable-function-scopes=PASS objects={count} results={work}')


if __name__ == '__main__':
    main()
