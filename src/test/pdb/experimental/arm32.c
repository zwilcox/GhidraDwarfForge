struct ForgePair {
    int first;
    int second;
};

__declspec(dllexport) volatile struct ForgePair forge_pair = {7, 17};

__declspec(dllexport) __declspec(noinline) int forge_seven(void) {
    return 7;
}
