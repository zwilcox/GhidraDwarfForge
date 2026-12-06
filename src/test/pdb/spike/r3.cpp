// Risk spike R3 (#261): what WinDbg needs to show C++ layouts and `this`. Freestanding:
// no RTTI, no exceptions, no heap, no virtual destructors. Every field has a distinct value.
volatile int sink;

struct Primary {
    int primary_value = 0x11;
    virtual int first() { return primary_value; }
};

struct Secondary {
    int secondary_value = 0x22;
    virtual int second() { return secondary_value; }
};

struct Derived : Primary, Secondary {
    int derived_value = 0x33;
    __attribute__((noinline)) int second() override
    {
        sink = derived_value;
        return derived_value + secondary_value;
    }
};

struct Shared {
    int shared_value = 0x44;
};

struct Left : virtual Shared {
    int left_value = 0x55;
};

struct Right : virtual Shared {
    int right_value = 0x66;
};

struct Diamond : Left, Right {
    int diamond_value = 0x77;
    __attribute__((noinline)) virtual int total()
    {
        sink = shared_value;
        return shared_value + left_value + right_value + diamond_value;
    }
};

__attribute__((noinline)) int call_through_secondary(Secondary *object)
{
    int result = object->second();
    sink = result;
    return result;
}

extern "C" int entry()
{
    Derived derived;
    Diamond diamond;
    int result = call_through_secondary(&derived);
    sink = result;
    return result + diamond.total();
}
