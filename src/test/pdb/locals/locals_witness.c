/* Freestanding Windows x64 debugger fixture. Two inline NOPs mark the stops inside the private procedure. */
typedef struct words {
    int low;
    int high;
} words;

volatile int seed = 7;
volatile int delta = 11;
volatile int observed;

__declspec(noinline) int track_values(int incoming, int increment) {
    volatile int stack_value = incoming + increment;
    int changing = 5 * incoming + increment;
    words split_value = {incoming + 3, increment - 2};
    __asm__ volatile(
        "nop"
        :
        : "a"(changing), "c"(incoming), "r"(split_value.low), "r"(split_value.high), "m"(stack_value)
        : "memory");
    stack_value += 13;
    /* Move the live value to EDX before the second stop and invalidate its first home. */
    __asm__ volatile("xor %%eax, %%eax" : "+d"(changing) : : "eax", "cc");
    __asm__ volatile(
        "nop"
        :
        : "d"(changing), "c"(incoming), "r"(split_value.low), "r"(split_value.high), "m"(stack_value)
        : "memory");
    observed = split_value.low + split_value.high;
    return changing + stack_value + incoming;
}

extern int forge_frame_pushes(int input);

__declspec(noinline) int forge_frame_leaf(int value) {
    return value + observed;
}

int entry(void) {
    int result = track_values(seed, delta);
    return result + forge_frame_pushes(seed);
}
