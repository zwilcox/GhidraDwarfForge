/*
 * Reference line records for the PDB writer's tests. sum's loop header maps to three
 * separate pieces of code, and entry's lines switch to lines-step.h and back.
 *
 * Regenerate the reference with clang 16.0.6 and lld-link 18.1.3:
 *
 *   clang-16 --target=x86_64-pc-windows-msvc -gcodeview -g -O0 -c lines.c -o lines.obj
 *   lld-link /nologo /debug /nodefaultlib /entry:entry /subsystem:console /out:lines.exe /pdb:lines.pdb lines.obj
 *   llvm-pdbutil dump -l -files lines.pdb
 *   llvm-pdbutil bytes -chunks -mod=0 lines.pdb
 */
#include "lines-part.h"

int counter;

int sum(int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        total += i;
    return total;
}

int entry(void)
{
    int value = sum(4);
#include "lines-step.h"
    counter = twice(value);
    return counter;
}
