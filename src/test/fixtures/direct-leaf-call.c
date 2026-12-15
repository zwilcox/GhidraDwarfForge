extern int perturb(int value);
extern int scramble(int value);
volatile int observed_before;
volatile int observed_after;
volatile int observed_result;
volatile int observed_calls;

__attribute__((noinline)) int carry_across_call(int value)
{
    observed_before = value;
    int response = perturb(value + 3);
    observed_after = value;
    return value + response;
}

/* The argument is still in its incoming register at the call and dead after it.
   The callee overwrites that register, so a suspended caller must not show it. */
__attribute__((noinline)) int hand_off(int value)
{
    observed_before = value;
    return scramble(value) + 1;
}

int main(void)
{
#define CHECK(value, count) \
    observed_result = carry_across_call(value); \
    if (observed_before != (value) || observed_after != (value) || \
            observed_result != (value) * 3 + 6 || observed_calls != (count)) { return 1; }
    CHECK(17, 1)
    CHECK(-17, 2)
    CHECK(0x1234567, 3)
#undef CHECK
#define HAND_OFF(value) \
    if (hand_off(value) != (value) * 5 + 1 || observed_before != (value)) { return 2; }
    HAND_OFF(17)
    HAND_OFF(-17)
    HAND_OFF(0x1234567)
#undef HAND_OFF
    return 0;
}
