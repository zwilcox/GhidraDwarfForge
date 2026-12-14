/*
 * Reference C++ class records for the PDB writer's tests: single, multiple and virtual
 * inheritance, virtual functions, overloads, static members, nested types, namespaces, a
 * class with private and protected members, a constructor and a static method.
 *
 * PdbClassesTest compares the writer with the PDBs this builds with clang 16.0.6 and
 * lld-link 18.1.3, for TARGET x86_64 and i686:
 *
 *     clang-16 --target=TARGET-pc-windows-msvc -fno-exceptions -fno-rtti -gcodeview -g -O0 \
 *         -c classes.cpp -o classes.obj
 *     lld-link /nologo /debug /nodefaultlib /entry:entry /subsystem:console \
 *         /out:classes.exe /pdb:classes.pdb classes.obj
 *
 * classes-TARGET.layout is TypeLayouts' "--cxx" listing of that PDB, and
 * classes-TARGET.symbols is ProcedureSymbols' listing.
 */
// No C runtime is linked, so the deleting destructors' operator delete is defined here.
void operator delete(void *) noexcept {}
void operator delete(void *, __SIZE_TYPE__) noexcept {}
extern "C" int _fltused = 0;

namespace shapes {

struct Base {
    int id;
    virtual ~Base() {}
    virtual int area() const { return 0; }
    static int count;
};

int Base::count;

struct Named {
    const char *name;
    virtual const char *label() const { return name; }
};

struct Square : Base {
    int side;
    int area() const override { return side * side; }
    void grow(int by) { side += by; }
    void grow(double by) { side += (int) by; }
};

struct Tagged : Base, Named {
    struct Tag {
        int value;
    };
    Tag tag;
    enum Kind { PLAIN, FANCY } kind;
    int area() const override { return tag.value; }
};

struct Shared : virtual Base {
    int shared;
};

struct Left : virtual Base {
    int left;
};

struct Right : virtual Base {
    int right;
};

struct Diamond : Left, Right {
    int diamond;
};

class Counter {
    int hidden;

protected:
    int seen;

public:
    Counter() : hidden(0), seen(0) {}
    static int limit() { return 8; }
    int next() { return ++hidden; }
};

}  // namespace shapes

int use(shapes::Base *base) {
    return base->area();
}

int entry() {
    shapes::Square square;
    square.side = 2;
    square.grow(3);
    square.grow(1.0);
    shapes::Tagged tagged;
    tagged.tag.value = 4;
    shapes::Diamond diamond;
    diamond.diamond = 5;
    shapes::Shared shared;
    shared.shared = 6;
    shapes::Counter counter;
    return use(&square) + use(&tagged) + use(&diamond) + diamond.id + shared.shared + shapes::Base::count
        + counter.next() + shapes::Counter::limit();
}
