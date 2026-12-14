// C++ types whose type records carry unique names. PdbTypesTest.referenceHashes holds the
// hash buckets of records from the PDB this builds, with clang 16.0.6 and lld-link 18.1.3:
//
//     clang-16 --target=x86_64-pc-windows-msvc -gcodeview -g -O0 -fno-exceptions -c unique.cpp -o unique.obj
//     lld-link /nologo /debug /nodefaultlib /entry:main /subsystem:console \
//         /out:unique.exe /pdb:unique.pdb unique.obj
//     llvm-pdbutil dump -types -type-extras unique.pdb
//
// Without the C runtime, the floating-point conversion needs _fltused defined here.
struct pair { int a; int b; };
namespace outer { struct pair { double c; }; }
union both { int i; float f; };
int use_local(void) { struct local { int x; } l = { 4 }; return l.x; }
int use_anon(void) { struct { int y; } a = { 5 }; return a.y; }
pair *p1; outer::pair *p2; both *p3;
int main(void) { return use_local() + use_anon() + (p1 ? p1->a : 0) + (p2 ? (int)p2->c : 0) + (p3 ? p3->i : 0); }
extern "C" int _fltused = 0;
