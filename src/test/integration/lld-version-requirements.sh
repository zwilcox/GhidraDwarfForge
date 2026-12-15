#!/usr/bin/env bash
set -euo pipefail

output=${1:?select a fixture output directory}
linker=${2:-ld.lld-18}
mkdir -p "$output"
cd "$output"

for name in left right; do
    printf 'int %s_value = 11;\n' "$name" > "$name.c"
    printf 'FORGE_%s_1 { global: %s_value; local: *; };\n' "${name^^}" "$name" > "$name.map"
    gcc -fPIC -shared -nostdlib "-Wl,-soname,lib$name.so" "-Wl,--version-script=$name.map" \
        "$name.c" -o "lib$name.so"
done

cat > example.c <<'EOF'
extern int left_value, right_value;
int entry(void) { return left_value + right_value; }
EOF
gcc -fno-pic -c example.c -o example.o
"$linker" --hash-style=both --dynamic-linker=/lib64/ld-linux-x86-64.so.2 -e entry \
    example.o -L. -lleft -lright -o lld-example
readelf -V lld-example > versions.log
python3 -B - <<'PY'
from pathlib import Path
import struct

elf = bytearray(Path("lld-example").read_bytes())
assert elf[:6] == b"\x7fELF\x02\x01"
struct.pack_into("<Q", elf, 40, 0)
struct.pack_into("<HH", elf, 60, 0, 0)
Path("lld-sectionless").write_bytes(elf)
PY
