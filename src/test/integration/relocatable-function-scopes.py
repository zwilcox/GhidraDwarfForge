"""Check section-relative ranges in compiler objects and identical-code folding in linked programs."""
import argparse
import hashlib
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

import compiler_reader_corpus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jar', type=Path, required=True)
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run.', dir=args.results)).resolve()
    checker = ['java', '-cp', args.jar.resolve(strict=True), 'ghidradwarfforge.validation.StrictDwarfChecker', '--verify-original']
    clang = shutil.which('clang') or shutil.which('clang-18') or shutil.which('clang-16')
    llvm = compiler_reader_corpus.llvm_dwarfdump()
    if not clang:
        raise RuntimeError('Clang is required')

    def check(command, log, error=None):
        result = subprocess.run(command, capture_output=True, text=True, cwd=work, timeout=45)
        output = result.stdout + result.stderr
        (work / log).write_text(output)
        if error is None:
            assert result.returncode == 0, (log, output)
        else:
            assert result.returncode == 1 and error in output, (log, output)
        return output

    reader_cases = []

    def verify(image, name, error=None):
        output = check([*checker, image], name + '.java', error)
        reader_cases.append(compiler_reader_corpus.fixture(args.results, image, '--verify-original', error))
        return output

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
                    verify(image, name)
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
            verify(image, name, error)
            if case != 'oversize':
                check([llvm, '--verify', '--debug-info', image], name + '.llvm', 'overlapping' if error else None)
            count += 1
    for obj in (*compiler_reader_corpus.exception_personality_objects(work), *compiler_reader_corpus.cross_target_frame_objects(work, llvm)):
        report = verify(obj, obj.name)
        assert int(re.search(r' frames=(\d+)', report)[1]) >= 2, report
        if obj.name.endswith(('-debug.o', '-unwind.o')):
            rows = int(re.search(r' line_rows=(\d+)', report)[1])
            assert (rows >= 2 if obj.name.endswith('-debug.o') else rows == 0), report
    for obj, diagnostic in compiler_reader_corpus.riscv_difference_controls(work):
        verify(obj, obj.name, diagnostic)
    for obj in compiler_reader_corpus.riscv_uleb_objects(work, llvm):
        report = verify(obj, obj.name)
        assert int(re.search(r' locations=(\d+)', report)[1]) > 0, report
    frame_controls = 0
    for kind, obj, linked in compiler_reader_corpus.frame_objects(work):
        for image in (obj, linked):
            frame_controls += 1
            output = verify(image, image.name, 'invalid CFI set_loc' if kind == 'backward' else None)
            if kind != 'backward':
                frames = check(['readelf', '--debug-dump=frames', image], image.name + '.frames')
                records = len(re.findall(r'(?m)^\w+ .*? (?:CIE|FDE)\b', frames))
                assert records >= 2 and f" frames={records} " in output, output
    for version, obj, linked in compiler_reader_corpus.grouped_type_objects(work):
        stem = obj.stem
        groups = check(['readelf', '--section-groups', '--wide', obj], stem + '.groups')
        unit_section = '.debug_types' if version == 4 else '.debug_info'
        assert len(re.findall(r'(?m)^\s*\[\s*\d+\]\s+' + re.escape(unit_section) + r'$', groups)) == 2, groups
        for image in (obj, linked):
            before = hashlib.sha256(image.read_bytes()).digest()
            check([llvm, '--verify', image], image.name + '.llvm')
            report = verify(image, image.name)
            assert ' units=3 ' in report and int(re.search(r' references=(\d+)', report)[1]) > 0, report
            assert hashlib.sha256(image.read_bytes()).digest() == before
    ambiguous = compiler_reader_corpus.duplicate_group_member_names(work)
    verify(ambiguous, ambiguous.stem, 'duplicate DWARF section')
    body = '__attribute__((noinline)) int NAME(int n) { return n + 1; }\n'
    main = 'int first(int); int second(int); int main(void) { return first(1) + second(2) != 5; }\n'
    for name in ('first', 'second'):
        (work / (name + '.c')).write_text(body.replace('NAME', name))
    (work / 'main.c').write_text(main)
    (work / 'together.c').write_text(body.replace('NAME', 'first') + body.replace('NAME', 'second') + main)
    for version in (4, 5):
        for together in (False, True):
            name = f'folded-v{version}-same-cu{int(together)}'
            inputs = ['together.c'] if together else ['first.c', 'second.c', 'main.c']
            image = work / name
            check(['gcc', '-O2', '-fno-ipa-icf', f'-gdwarf-{version}', '-ffunction-sections',
                '-fuse-ld=gold', '-Wl,--icf=all', *inputs, '-o', image], name + '.build')
            before = hashlib.sha256(image.read_bytes()).digest()
            check([image], name + '.run')
            symbols = subprocess.check_output(['nm', '-S', image], text=True)
            folded = re.findall(r'(?m)^([0-9a-f]+) ([0-9a-f]+) T (first|second)$', symbols)
            assert len(folded) == 2 and folded[0][:2] == folded[1][:2] and int(folded[0][1], 16) > 0, folded
            verify(image, name)
            result = subprocess.run([llvm, '--verify', image], cwd=work, capture_output=True, text=True, timeout=45)
            output = result.stdout + result.stderr
            (work / (name + '.llvm')).write_text(output)
            # LLVM 18 diagnoses the repeated CU tuple and sibling DIEs for same-CU gold folding.
            # Other LLVM versions may accept both forms.
            if result.returncode:
                errors = [line for line in output.splitlines() if line.startswith('error:')]
                assert together and result.returncode == 1 and errors and all(
                    line.startswith(('error: DIE has overlapping ranges in DW_AT_ranges attribute:',
                                     'error: DIEs have overlapping address ranges:')) for line in errors), output
            assert hashlib.sha256(image.read_bytes()).digest() == before
    compiler_reader_corpus.save(args.results, reader_cases)
    print(f'relocatable-function-scopes=PASS objects={count} folded-executables=4 grouped-type-controls=4 frame-controls={frame_controls} results={work}')


if __name__ == '__main__':
    main()
