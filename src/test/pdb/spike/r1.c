/* Risk spike R1 (#261): where WinDbg finds parameters and locals. Freestanding, no C runtime.
   Inputs come from volatile globals so the compiler cannot fold them, and every value is
   fixed, so the expected value of each variable at each stop is known. */
struct pair { int lo; int hi; };

volatile int input_a = 3;
volatile int input_b = 4;
volatile int input_lo = 11;
volatile int input_hi = 22;
volatile int sink;

__attribute__((noinline)) int observe(int value)
{
    sink = value;
    return value + 1;
}

__attribute__((noinline)) int observe_buffer(int *buffer, int count)
{
    int total = 0;
    for (int index = 0; index < count; index++) {
        total += buffer[index];
    }
    sink = total;
    return total;
}

__attribute__((noinline)) int locations(int a, int b, struct pair p)
{
    int sum = a + b;
    int moved = observe(sum);
    struct pair local = { p.lo + moved, p.hi + sum };
    int buffer[3] = { a, b, local.lo };
    int product = moved * local.hi;
    observe_buffer(buffer, 3);
    int late = observe(local.lo + local.hi);
    return late + product + sum + buffer[2];
}

int entry(void)
{
    struct pair p = { input_lo, input_hi };
    return locations(input_a, input_b, p);
}
