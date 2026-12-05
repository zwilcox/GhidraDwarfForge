/*
 * Freestanding RISC-V Linux user-mode fixture shared by the RV32 and RV64
 * profiles. It needs no C library, so the same source builds as RV32GC
 * ILP32D and RV64GC LP64D, non-PIE and static PIE. Data holds no absolute
 * pointers: a static PIE therefore needs no self-relocation before main.
 */
#include <stdint.h>

struct rv_pair {
    int32_t left;
    int32_t right;
};

volatile int32_t rv_int_sink;
volatile float rv_float_sink;
volatile double rv_double_sink;
struct rv_pair rv_pair_global = { 11, 31 };

__attribute__((noinline))
int32_t rv_combine(int32_t left, int32_t right) {
    int32_t sum = left + right;
    rv_int_sink = sum;
    return sum * 3;
}

__attribute__((noinline))
double rv_scale(double value, float factor) {
    double scaled = value * (double)factor;
    rv_double_sink = scaled;
    return scaled + 0.5;
}

__attribute__((noinline))
float rv_average(const struct rv_pair *pair) {
    float total = (float)(pair->left + pair->right);
    float average = total / 2.0f;
    rv_float_sink = average;
    return average;
}

__attribute__((noinline))
int32_t rv_count_down(int32_t start) {
    int32_t steps = 0;
    while (start > 0) {
        start -= 7;
        steps++;
    }
    rv_int_sink = steps;
    return steps;
}

int main(void) {
    int32_t combined = rv_combine(rv_pair_global.left, rv_pair_global.right);
    double scaled = rv_scale(2.25, 4.0f);
    float average = rv_average(&rv_pair_global);
    int32_t steps = rv_count_down(combined);
    return combined == 126 && scaled == 9.5 && average == 21.0f && steps == 18 ? 0 : 1;
}
