/* The extra translation unit keeps the calls opaque and exercises saved nonvolatile registers. */
extern int forge_frame_leaf(int value);

__declspec(dllexport) __declspec(noinline) int forge_frame_pushes(int input) {
    int first = forge_frame_leaf(input);
    int second = forge_frame_leaf(first);
    volatile int saved = input;
    return first + second + saved + input;
}
