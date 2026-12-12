/* Probe for #291: by-value aggregates that Windows x64 passes by reference. */
struct pair { long long first; long long second; };
int sink;
__attribute__((noinline)) static int touch(int value)
{
    sink += value;
    return sink;
}
__attribute__((noinline)) static int by_register(struct pair input, int factor)
{
    int total = (int)(input.first + input.second) * factor;
    return total;
}
__attribute__((noinline)) static int by_spill(struct pair input, int factor)
{
    int total = touch(factor);
    total += (int)(input.first + input.second);
    return total;
}
int entry(void)
{
    struct pair value = { 3, 4 };
    sink = by_register(value, 5) + by_spill(value, 6);
    return sink;
}
