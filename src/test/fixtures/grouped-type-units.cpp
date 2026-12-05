struct Point {
    int x, y;
};

struct Rect {
    Point a, b;
};

Rect rect;

template<class T>
__attribute__((noinline)) T& identity(T& value) {
    return value;
}

int main() {
    return identity(rect).b.y;
}
