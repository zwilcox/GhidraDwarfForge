/*
 * Reference local variable records for the PDB writer's tests: parameters, locals, a
 * function static, and nested and sibling scopes that shadow names. At -O0 clang gives
 * frame-relative locations, and an over-aligned local makes clang address the frame
 * through a register; at -O2, registers and a value split across registers.
 *
 * Regenerate the references with clang 16.0.6 and lld-link 18.1.3, for OPT 0 and 2:
 *
 *   clang-16 --target=x86_64-pc-windows-msvc -gcodeview -g -OOPT -c locals.c -o locals-OOPT.obj
 *   lld-link /nologo /debug /nodefaultlib /entry:entry /subsystem:console /out:locals-OOPT.exe /pdb:locals-OOPT.pdb locals-OOPT.obj
 *   llvm-pdbutil dump -symbols locals-OOPT.pdb
 *
 * The x86, ARM64 and ARM32 references use the same commands with
 * --target=TARGET-pc-windows-msvc for TARGET i686, aarch64 and thumbv7, and the names
 * locals-TARGET-OOPT. Their .symbols files hold what PdbWriterTest's ProcedureSymbols
 * prints for each PDB, and locals-i686-OOPT.fpo the rows of `llvm-pdbutil dump -fpo`'s new
 * frame data table, without trailing spaces.
 */
typedef struct pair {
    int low;
    int high;
} pair;

int sink;

__declspec(noinline) int scopes(int count, int step)
{
    static int calls;
    int total = 0;
    calls++;
    for (int i = 0; i < count; i++) {
        int total = i * step;
        sink += total;
    }
    {
        int i = step;
        {
            int i = count;
            sink -= i;
        }
        total += i;
    }
    return total + calls;
}

__declspec(noinline) long long split(pair value)
{
    pair copy = value;
    sink = copy.low;
    return (long long) copy.high << 32 | (unsigned) copy.low;
}

__declspec(noinline) int aligned(int seed)
{
    __declspec(align(32)) int block[8];
    for (int i = 0; i < 8; i++)
        block[i] = seed + i;
    sink = block[seed & 7];
    return block[0];
}

int entry(void)
{
    pair value = {sink, 2};
    return scopes(sink, 3) + (int) split(value) + aligned(sink);
}
