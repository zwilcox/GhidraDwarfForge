/* Independent compiler line table for the four original-x64 source steps. */
__declspec(dllexport) __declspec(noinline) int write_steps(volatile int *slots) {
    slots[0] = 17;
    slots[1] = slots[4] + 29;
    slots[2] = 41;
    slots[3] = 53;
    return slots[3];
}

static volatile int storage[5];

int entry(void) {
    return write_steps(storage);
}
