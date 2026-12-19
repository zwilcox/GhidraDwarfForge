extern volatile int observed_calls;
__attribute__((noinline)) int perturb(int value)
{
    observed_calls++;
    return value * 2;
}

volatile int observed_scrambles;
__attribute__((noinline)) int scramble(int value)
{
    observed_scrambles++;
    /* Overwrite the incoming argument register while the caller is suspended. */
#if defined(__x86_64__)
    __asm__ volatile ("movl $0x5a5a5a5a, %%edi" ::: "rdi");
#elif defined(__aarch64__)
    __asm__ volatile ("mov w0, #0x5a5a" ::: "x0");
#else
#error "unsupported fixture target"
#endif
    return value * 5;
}
