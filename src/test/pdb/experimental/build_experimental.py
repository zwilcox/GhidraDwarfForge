"""Build the four static-review fixtures from public source and verify their original PE contents."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
# Opcode bytes are an independent witness. The PE always receives the section produced by the assembler.
LEGACY = {
    "mips": (0x0166, "mipsel-unknown-linux-gnu", "070002240800e00300000000"),
    "powerpc": (0x01f0, "powerpcle-unknown-linux-gnu", "070060382000804e"),
    "sh4": (0x01a6, None, "07e00b000900"),
}


def run(args, directory):
    result = subprocess.run([str(arg) for arg in args], cwd=directory, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=90)
    return result.stdout.decode()


def tool(name, suffix=""):
    found = shutil.which(name + suffix) or shutil.which(name)
    if not found:
        raise FileNotFoundError(name + suffix)
    return found


def legacy_pe(machine, code):
    pe = bytearray(0x600)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3c, 0x80)
    pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x84, machine, 2, 0, 0, 0, 0xe0, 0x0103)
    optional = 0x98
    struct.pack_into("<HBBIIIIII", pe, optional, 0x10b, 0, 0, 0x200, 0x200, 0, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", pe, optional + 28,
                     0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x3000, 0x200, 0,
                     3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    table = optional + 0xe0
    struct.pack_into("<8sIIIIIIHHI", pe, table, b".text", len(code), 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", pe, table + 40, b".data", 8, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0xc0000040)
    pe[0x200:0x200+len(code)] = code
    struct.pack_into("<ii", pe, 0x400, 7, 17)
    return pe


def build(args):
    for name in (*LEGACY, "arm32"):
        out = args.out.resolve() / name
        out.mkdir(parents=True)
        if name == "arm32":
            source = HERE / "arm32.c"
            run([args.clang or tool("clang", args.llvm_suffix), "--target=armv7-pc-windows-msvc", "-O1", "-g", "-gcodeview",
                 "-ffreestanding", "-c", source, "-o", "leaf.obj"], out)
            run([args.linker or tool("lld-link", args.llvm_suffix), "/machine:arm", "/nodefaultlib", "/subsystem:console",
                 "/entry:forge_seven", "/debug:full", "/brepro", "/pdb:compiler.pdb", "/pdbaltpath:legacy.pdb",
                 "/map:legacy.map", "/out:legacy.exe", "leaf.obj"], out)
            machine = 0x01c4
        else:
            machine, triple, expected = LEGACY[name]
            source = HERE / (name + ".s")
            if triple:
                run([tool("llvm-mc", args.llvm_suffix), "-triple=" + triple, "-filetype=obj", source, "-o", "leaf.o"], out)
                objcopy = tool("llvm-objcopy", args.llvm_suffix)
                objdump = [tool("llvm-objdump", args.llvm_suffix), "-dr", "leaf.o"]
                relocations = run([tool("llvm-readobj", args.llvm_suffix), "--relocations", "leaf.o"], out)
                if "Relocations [\n]" not in relocations:
                    raise ValueError(f"{name} has object relocations: {relocations}")
            else:
                run([tool("sh4-linux-gnu-as"), "--little", "--isa=sh4", "-o", "leaf.o", source], out)
                objcopy = tool("sh4-linux-gnu-objcopy")
                objdump = [tool("sh4-linux-gnu-objdump"), "-dr", "leaf.o"]
                relocations = run([tool("sh4-linux-gnu-objdump"), "-r", "leaf.o"], out)
                if "RELOCATION RECORDS" in relocations:
                    raise ValueError("Unexpected SH4 object relocation")
            run([objcopy, "--dump-section", ".text=leaf.bin", "leaf.o"], out)
            actual = (out / "leaf.bin").read_bytes()
            if actual != bytes.fromhex(expected):
                raise ValueError(f"{name} assembler produced {actual.hex()}, expected {expected}")
            (out / "instructions.txt").write_text(run(objdump, out))
            (out / "legacy.exe").write_bytes(legacy_pe(machine, actual))
        image = (out / "legacy.exe").read_bytes()
        pe, = struct.unpack_from("<I", image, 0x3c)
        if image[pe:pe+4] != b"PE\0\0" or struct.unpack_from("<H", image, pe+4)[0] != machine:
            raise ValueError(f"Incorrect original PE machine for {name}")
        if name == "arm32":
            inspection = run([tool("llvm-readobj", args.llvm_suffix), "--file-headers", "--sections", "--coff-exports",
                              "--coff-debug-directory", "legacy.exe"], out)
        else:
            inspection = run([tool("llvm-readobj", args.llvm_suffix), "--file-headers", "--sections", "legacy.exe"], out)
        (out / "headers.txt").write_text(inspection)
        entry, global_rva = 0x1000, 0x2000
        if name == "arm32":
            exported = dict((item, int(raw, 16)) for item, raw in
                re.findall(r"Name: (forge_pair|forge_seven)\s+RVA: (0x[0-9a-fA-F]+)", inspection))
            if set(exported) != {"forge_pair", "forge_seven"}:
                raise ValueError("Could not identify the ARM fixture function and aggregate in the original export table")
            entry, global_rva = exported["forge_seven"] & ~1, exported["forge_pair"]
        optional = pe + 24
        count = struct.unpack_from("<H", image, pe + 6)[0]
        table = optional + struct.unpack_from("<H", image, pe + 20)[0]
        sections = [struct.unpack_from("<IIII", image, table + i*40 + 8) for i in range(count)]
        def offset(rva, length):
            matches = [raw + rva - base for virtual, base, disk, raw in sections
                       if base <= rva and rva + length <= base + min(disk, virtual)]
            if len(matches) != 1:
                raise ValueError(f"Original RVA {rva:#x} is not uniquely file-backed")
            return matches[0]
        if struct.unpack_from("<ii", image, offset(global_rva, 8)) != (7, 17):
            raise ValueError("Original structure field values do not match the authored fixture")
        if name == "arm32":
            # Thumb MOVS r0,#7 followed by BX lr.
            start = offset(entry, 4)
            if image[start:start + 4] != bytes.fromhex("07207047"):
                raise ValueError("ARM leaf differs from the verified Thumb return sequence")
        report = {"profile": name, "machine": machine, "imageSha256": hashlib.sha256(image).hexdigest(),
                  "sourceSha256": hashlib.sha256(source.read_bytes()).hexdigest(), "validation": "experimental-static",
                  "functionRva": entry, "globalRva": global_rva}
        (out / "original.json").write_text(json.dumps(report, indent=4) + "\n")
        print(f"{name} original PE 0x{machine:04x} {report['imageSha256']}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--llvm-suffix", default="")
    parser.add_argument("--clang")
    parser.add_argument("--linker")
    build(parser.parse_args())
