// MSVC RTTI and CodeView reference for the installed exporter's C++ debugger fixture.
#define EXPORTED __declspec(dllexport)
#define NOINLINE __declspec(noinline)

extern "C" {
    EXPORTED volatile int observed_value;
    EXPORTED const void * volatile observed_object;
    EXPORTED NOINLINE int record_class_values(const void *object, int value) {
        observed_object = object;
        observed_value = value;
        return value;
    }
}

namespace left {
struct EXPORTED Tag { int value; };
}
namespace right {
struct EXPORTED Tag { int value; int generation; };
}

namespace shapes {
struct EXPORTED Base {
    int id;
    virtual NOINLINE int measure() const;
};
int Base::measure() const { return id; }

struct EXPORTED Single : Base {
    int height;
    NOINLINE int measure() const override;
};
int Single::measure() const { return id + height; }

struct EXPORTED Label {
    int code;
    virtual NOINLINE int label() const;
};
int Label::label() const { return code; }

struct EXPORTED Shared {
    int version;
    virtual NOINLINE int revision() const;
};
int Shared::revision() const { return version; }

struct EXPORTED LeftArm : virtual Shared { int first; };
struct EXPORTED RightArm : virtual Shared { int second; };

struct EXPORTED Drawing : Single, Label, LeftArm, RightArm {
    Drawing() = default;
    Drawing(const Drawing &) = delete;
    Drawing &operator=(const Drawing &) = delete;

    left::Tag left_tag;
    right::Tag right_tag;
    NOINLINE int measure() const override;
    NOINLINE int label() const override;
    NOINLINE int adjust(int amount) const;
    NOINLINE double adjust(double amount) const;
};

int Drawing::measure() const {
    int total = id + height + code + first + second + version
        + left_tag.value + right_tag.value + right_tag.generation;
    return record_class_values(this, total);
}

int Drawing::label() const { return code + right_tag.generation; }
int Drawing::adjust(int amount) const { return amount + left_tag.value; }
double Drawing::adjust(double amount) const { return amount + right_tag.value; }

EXPORTED NOINLINE int dispatch_measure(const Base *base) { return base->measure(); }
EXPORTED NOINLINE int dispatch_label(const Label *base) { return base->label(); }
}

extern "C" EXPORTED NOINLINE int fixture_entry() {
    shapes::Drawing drawing;
    drawing.id = 3;
    drawing.height = 5;
    drawing.code = 7;
    drawing.first = 11;
    drawing.second = 13;
    drawing.version = 17;
    drawing.left_tag.value = 19;
    drawing.right_tag.value = 23;
    drawing.right_tag.generation = 29;

    int measured = shapes::dispatch_measure(&drawing);
    int labelled = shapes::dispatch_label(&drawing);
    return measured == 127 && labelled == 36 && drawing.adjust(2) == 21
        && drawing.adjust(2.0) == 25.0 && observed_object == &drawing ? 0 : 1;
}
