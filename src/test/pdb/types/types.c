/*
 * Reference types for the PDB writer's type tests (#268). PdbTypesTest models these
 * types, and types-ARCH.layout holds the layouts of the PDB that clang and lld-link wrote
 * for them, where ARCH is x86_64 or i686. To regenerate one with clang 16.0.6, lld-link
 * 18.1.3 and llvm-pdbutil 18.1.3:
 *
 *     clang-16 --target=ARCH-pc-windows-msvc -gcodeview -g -O0 -c types.c -o types-ARCH.obj
 *     lld-link /nologo /debug /nodefaultlib /entry:entry /subsystem:console \
 *         /out:types-ARCH.exe /pdb:types-ARCH.pdb types-ARCH.obj
 *     java -cp PORTABLE_TEST_CLASSES:MAIN_CLASSES:JUNIT ghidradwarfforge.pdb.TypeLayouts \
 *         types-ARCH.pdb > types-ARCH.layout
 *
 * The layouts hold no paths or line numbers, so neither the directory nor these comments
 * change them.
 */
typedef unsigned int count_t;
enum color { RED = -2, GREEN = 7, BLUE = 0x12345678 };
struct node { int value; struct node *next; };
struct left;
struct right { struct left *peer; short tag; };
struct left { struct right *peer; char tag; };
struct flags { unsigned low : 3; unsigned mid : 9; int high : 20; unsigned char last : 1; };
struct holder {
    int before;
    union { int as_int; float as_float; };
    struct { char x; char y; };
    int after;
};
struct grid { const volatile double cells[3][4]; count_t count; enum color tint; };
typedef int (*callback_t)(struct node *, ...);
union number { int i; float f; double d; unsigned char bytes[8]; };
struct mixed {
    union number value;
    struct node nodes[2];
    int *plain;
    const int *to_const;
    int *const const_pointer;
    void *opaque;
    signed char sc;
    unsigned char uc;
    short s;
    unsigned short us;
    long l;
    unsigned long ul;
    long long ll;
    unsigned long long ull;
    _Bool flag;
    float single;
    double twice;
};
/* 2200 members: the field list passes 0xFF00 bytes and needs continuation records. */
#define WIDE(n) int wide_member_with_a_long_name_##n;
#define WIDE10(p) WIDE(p##0) WIDE(p##1) WIDE(p##2) WIDE(p##3) WIDE(p##4) WIDE(p##5) WIDE(p##6) WIDE(p##7) WIDE(p##8) WIDE(p##9)
#define WIDE100(p) WIDE10(p##0) WIDE10(p##1) WIDE10(p##2) WIDE10(p##3) WIDE10(p##4) WIDE10(p##5) WIDE10(p##6) \
    WIDE10(p##7) WIDE10(p##8) WIDE10(p##9)
#define WIDE1000(p) WIDE100(p##0) WIDE100(p##1) WIDE100(p##2) WIDE100(p##3) WIDE100(p##4) WIDE100(p##5) WIDE100(p##6) \
    WIDE100(p##7) WIDE100(p##8) WIDE100(p##9)
struct wide { WIDE1000(0) WIDE1000(1) WIDE100(20) WIDE100(21) };
volatile int sink;
int _fltused;
int use_scope_a(void) { struct scoped { int a; } s = { 1 }; return s.a; }
int use_scope_b(void) { struct scoped { double b; char c; } s = { 2, 3 }; return (int)s.b + s.c; }
int entry(struct node *n, struct left *l, struct flags *f, struct holder *h, struct grid *g, callback_t cb, struct wide *w, struct mixed *m)
{
    return n->value + l->tag + f->mid + h->as_int + (int)g->cells[1][2] + cb(n) + w->wide_member_with_a_long_name_0001
        + use_scope_a() + use_scope_b() + m->sc;
}
