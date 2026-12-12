// Source-built PE debugger fixture. The volatile inputs preserve the calls in an optimized image.
#define EXPORTED __declspec(dllexport) __declspec(noinline)
extern "C" {
    volatile int seed = 7;
    volatile int observed;
#if defined(_M_IX86)
    __declspec(align(16)) volatile int observed_plus_one;
    __declspec(align(16)) volatile int observed_plus_two;
    __declspec(align(16)) volatile int observed_plus_three;
#else
    __declspec(align(16)) volatile int progression[4];
#endif
    int _fltused = 0;
}

extern "C" EXPORTED int __cdecl cdecl_calc(int first, int second) {
    __asm__ volatile("nop" ::: "memory");
    volatile int subtotal = first + second;
#if defined(_M_IX86)
    // Keep all four source stores in the relocated accumulator form verified by x86 frame capture.
    __asm__ volatile("movl %0, _observed_plus_one" : : "a"(first) : "memory");
    __asm__ volatile("movl %0, _observed_plus_two" : : "a"(first) : "memory");
    __asm__ volatile("movl %0, _observed_plus_three" : : "a"(first) : "memory");
    __asm__ volatile("movl %0, _observed" : : "a"(first) : "memory");
#else
    progression[0] = first;
    progression[1] = second;
    progression[2] = first;
    progression[3] = second;
    observed = subtotal;
#endif
    return subtotal + 1;
}

#if defined(_M_IX86)
extern "C" EXPORTED int __stdcall stdcall_calc(int first, int second) {
    int result = cdecl_calc(first, second);
    return result + 2;
}

extern "C" EXPORTED int __fastcall fastcall_calc(int first, int second, int third) {
    int result = stdcall_calc(first, second);
    return result + third;
}

struct Accumulator {
    int base;
    EXPORTED int __thiscall bump(int delta);
};

int Accumulator::bump(int delta) {
    int result = fastcall_calc(base, delta, 13);
    return result + base;
}
#endif

#if defined(_M_ARM64)
struct FloatPair {
    float low;
    float high;
};

extern "C" EXPORTED int arm_arguments(int first, double scale, FloatPair weight, int second,
        int third, int fourth, int fifth, int sixth, int seventh, int eighth, int ninth) {
    // Keep the addressable parameter alive while the debugger inspects its two members.
    __asm__ volatile("nop"
                     : : "m"(weight) : "memory");
    volatile int scaled = static_cast<int>(scale) + static_cast<int>(weight.low + weight.high);
    int result = cdecl_calc(first, second);
    return result + scaled + third + fourth + fifth + sixth + seventh + eighth + ninth;
}
#endif

extern "C" EXPORTED int __cdecl entry() {
    int value = seed;
#if defined(_M_IX86)
    Accumulator accumulator = { value };
    return accumulator.bump(11);
#elif defined(_M_ARM64)
    return arm_arguments(value, 4.0, { 1.0f, 2.0f }, 11, 3, 4, 5, 6, 7, 8, 9);
#else
#error This fixture requires a Windows x86 or ARM64 target.
#endif
}
