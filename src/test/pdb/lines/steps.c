extern int write_steps(volatile int *slots);
extern int after_gap(void);

volatile int slots[5];

__declspec(noinline) int entry(void) {
    return write_steps(slots) + after_gap();
}
