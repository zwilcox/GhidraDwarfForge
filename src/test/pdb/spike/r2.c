/* Risk spike R2 (#261): when an x86 stack walk needs frame data. Three frames with stack
   adjustments and no inlining or tail calls: outer (cdecl) -> middle (fastcall) -> leaf (stdcall).
   Inputs come from volatile globals; every value is fixed. */
volatile int input = 5;
volatile int sink;

__attribute__((noinline)) int __stdcall leaf(int a, int b)
{
    volatile int scratch[4] = { a, b, a + b, a * b };
    sink = scratch[2] + scratch[3];
    return scratch[0] - scratch[1];
}

__attribute__((noinline)) int __fastcall middle(int x, int y)
{
    volatile int scratch[3] = { x, y, x * y };
    int result = leaf(x + 1, y + 2);
    sink = result + scratch[2];
    return result * 2;
}

__attribute__((noinline)) int outer(int value)
{
    volatile int scratch[2] = { value, value + 1 };
    int result = middle(scratch[0], scratch[1]);
    sink = result;
    return result + 3;
}

int entry(void)
{
    return outer(input);
}
