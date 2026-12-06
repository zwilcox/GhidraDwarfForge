/*
 * Redistributable bare-metal fixture shared by every raw Cortex-M profile.
 * FORGE_FPU adds hard-float single-precision code, and FORGE_FPU_DOUBLE adds
 * double-precision arithmetic for a double-precision FPU. Nothing divides,
 * so ARMv6-M needs no runtime library.
 */
typedef int i32;
typedef unsigned int u32;

struct profile_pair {
    i32 left;
    i32 right;
};

volatile u32 profile_status;
volatile i32 profile_int_sink;
volatile i32 profile_bss_counter;
struct profile_pair profile_pair_global = { 11, 31 };

__attribute__((noinline)) i32 profile_combine(i32 left, i32 right)
{
    i32 sum = left + right;
    profile_int_sink = sum;
    return sum * 3;
}

__attribute__((noinline)) i32 profile_sum_pair(const struct profile_pair *pair)
{
    return pair->left + pair->right;
}

__attribute__((noinline)) i32 profile_count_down(i32 start)
{
    i32 steps = 0;
    while (start > 0) {
        start -= 7;
        steps++;
        profile_bss_counter++;
    }
    return steps;
}

#ifdef FORGE_FPU
volatile float profile_float_sink;

__attribute__((noinline)) float profile_scale(float value, float factor)
{
    float scaled = value * factor;
    profile_float_sink = scaled;
    return scaled + 0.5f;
}
#endif

#ifdef FORGE_FPU_DOUBLE
volatile double profile_double_sink;

__attribute__((noinline)) double profile_mix(double value, double weight)
{
    double mixed = value * weight;
    profile_double_sink = mixed;
    return mixed + 0.25;
}
#endif

__attribute__((noinline)) void profile_main(void)
{
    u32 failures = 0;
    i32 combined = profile_combine(11, 31);
    if (combined != 126) failures |= 1;
    if (profile_sum_pair(&profile_pair_global) != 42) failures |= 2;
    if (profile_count_down(combined) != 18 || profile_bss_counter != 18) failures |= 4;
#ifdef FORGE_FPU
    if (profile_scale(2.25f, 4.0f) != 9.5f || profile_float_sink != 9.0f) failures |= 8;
#endif
#ifdef FORGE_FPU_DOUBLE
    if (profile_mix(2.5, 0.75) != 2.125 || profile_double_sink != 1.875) failures |= 16;
#endif
    profile_status = failures ? 0xbad00000u | failures : 0x600d600du;
}
