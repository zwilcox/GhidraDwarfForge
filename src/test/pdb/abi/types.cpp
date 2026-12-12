// Freestanding Windows x64 fixture for compiler PDB and saved Ghidra type comparisons.
static_assert(sizeof(void*) == 8 && sizeof(long) == 4 && sizeof(wchar_t) == 2);

enum Color : unsigned short {
    Red = 3,
    Blue = 11
};

union Word {
    unsigned int whole;
    unsigned char bytes[4];
};

struct Flags {
    unsigned int enabled : 1;
    unsigned int mode : 3;
    unsigned int count : 12;
};

struct Chain;
typedef int (*Callback)(Chain*, unsigned short);

struct Chain {
    long value;
    wchar_t wide;
    Color color;
    Flags flags;
    Word word;
    unsigned char bytes[3];
    Chain* next;
    Callback callback;
};

struct Pair {
    long long first;
    long long second;
};

struct Triple {
    unsigned char raw[3];
};

struct Small {
    unsigned int value;
};

union OddUnion {
    unsigned char raw[3];
};

struct FloatBox {
    float value;
};

// These C-linkage definitions also give a relocation-labelled call for the ABI oracle.
extern "C" __declspec(noinline) OddUnion copy_odd(OddUnion input, int increment) {
    input.raw[1] += static_cast<unsigned char>(increment);
    return input;
}

extern "C" __declspec(noinline) FloatBox box_float(FloatBox input, float increment) {
    input.value += increment;
    return input;
}

extern "C" {
    int _fltused = 1;
    Chain chain;
    volatile double observed_real;
    volatile long long observed_integer;
}

extern "C" __declspec(noinline) int score(Chain* node, unsigned short extra) {
    return node->value + node->word.whole + node->wide + extra;
}

extern "C" __declspec(noinline) long long mixed(int first, double second, Chain* third,
        float fourth, long long fifth) {
    observed_real = second + fourth;
    return first + third->callback(third, third->color) + fifth;
}

extern "C" __declspec(noinline) Pair transform(Pair input, int increment) {
    Pair result;
    result.first = input.first + increment;
    result.second = input.second - increment;
    return result;
}

extern "C" __declspec(noinline) unsigned int aggregate_arguments(Small word, Triple bytes, int add) {
    return word.value + bytes.raw[0] + bytes.raw[2] + add;
}

extern "C" __declspec(noinline) int variadic_probe(int count, ...) {
    __builtin_va_list arguments;
    __builtin_va_start(arguments, count);
    double value = __builtin_va_arg(arguments, double);
    int weight = __builtin_va_arg(arguments, int);
    __builtin_va_end(arguments);
    observed_real = value;
    return count + weight;
}

extern "C" int entry() {
    Chain* current = &chain;
    current->value = 21;
    current->wide = L'A';
    current->color = Blue;
    current->flags.enabled = 1;
    current->flags.mode = 2;
    current->flags.count = 17;
    current->word.whole = 0x102;
    current->bytes[1] = 9;
    current->next = current;
    current->callback = score;
    Pair input = { 123, 456 };
    Pair result = transform(input, 7);
    Small small = { 19 };
    Triple triple = { { 3, 4, 5 } };
    observed_integer = mixed(2, 3.5, current, 1.5f, result.first);
    OddUnion odd = { { 1, 2, 3 } };
    FloatBox box = { 1.25f };
    observed_integer += copy_odd(odd, 1).raw[1];
    observed_real += box_float(box, 1.0f).value;
    return aggregate_arguments(small, triple, static_cast<int>(result.second)) + variadic_probe(2, 4.25, 8);
}
