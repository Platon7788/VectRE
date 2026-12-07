// EH-FLOW E1: one exported function per x86 C++ EH shape. Every observable
// effect goes through the two volatile globals, so the optimizer keeps the
// order of constructors, destructors and catches. Built several ways by
// cxx_exception_view_test/eh_flow.rs (/O2, /Od, /O1, /EHsc, /EHa, x64).
#include <stdlib.h>

extern "C" {
__declspec(dllexport) volatile int eh_input = 0;
__declspec(dllexport) volatile int eh_trace = 0;
}

// Throws only for an input the fixtures never pass, but the compiler cannot
// know that: every call is a potential throw point.
__declspec(noinline) void eh_may_throw(int x) {
    if (x == eh_input + 1000) throw x;
    eh_trace = eh_trace + x;
}

// Never returns and never throws.
__declspec(noreturn) __declspec(noinline) void eh_fatal(int code) {
    eh_trace = code;
    abort();
}

// A non-trivial destructor: its effect is visible through the global.
struct Tracer {
    int tag;
    explicit Tracer(int t) : tag(t) { eh_trace = eh_trace * 3 + t; }
    ~Tracer() { eh_trace = eh_trace * 5 + tag; }
    Tracer(const Tracer &) = delete;
    Tracer &operator=(const Tracer &) = delete;
};

// 1: three nested objects, several normal blocks.
__declspec(dllexport) __declspec(noinline) int eh_multi_cleanup(int x) {
    Tracer a(1);
    eh_may_throw(x);
    Tracer b(2);
    eh_may_throw(x + 1);
    {
        Tracer c(3);
        eh_may_throw(x + 2);
    }
    if (x > 10) {
        eh_may_throw(x + 3);
        return eh_trace;
    }
    return x;
}

// 2: the object exists on one path only.
__declspec(dllexport) __declspec(noinline) int eh_branch_state(int x) {
    int r;
    if (x & 1) {
        Tracer a(4);
        eh_may_throw(x);
        r = eh_trace;
    } else {
        eh_may_throw(x + 7);
        r = x;
    }
    eh_may_throw(r);
    return r;
}

// 3: an object constructed and destroyed on every iteration.
__declspec(dllexport) __declspec(noinline) int eh_loop(int n) {
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        Tracer t(i);
        eh_may_throw(i);
        sum += eh_trace;
    }
    return sum;
}

// 4: a frame large enough for the size-optimizing prologue helper.
__declspec(dllexport) __declspec(noinline) int eh_prolog_helper(int x) {
    Tracer a(6);
    volatile int buffer[16];
    for (int i = 0; i < 16; ++i) buffer[i] = x + i;
    eh_may_throw(buffer[x & 15]);
    Tracer b(7);
    eh_may_throw(buffer[(x + 1) & 15]);
    return eh_trace;
}

// 5: the UE2 guard: no catch returns into the function.
__declspec(dllexport) __declspec(noinline) int eh_guard(int x) {
    try {
        Tracer t(5);
        eh_may_throw(x);
        return eh_trace + x;
    } catch (int code) {
        eh_trace = code;
        throw;
    } catch (const char *) {
        eh_fatal(2);
    } catch (...) {
        eh_trace = -1;
        throw;
    }
}

// 6: negative control: the catch continues in the function.
__declspec(dllexport) __declspec(noinline) int eh_catch_returns(int x) {
    int r = x;
    try {
        eh_may_throw(x);
        r = eh_trace;
    } catch (int code) {
        eh_trace = code;
        r = -code;
    }
    return r * 2;
}

// 7: where the catch continues depends on the caught value.
__declspec(dllexport) __declspec(noinline) int eh_catch_select(int x) {
    int r = 0;
    try {
        eh_may_throw(x);
        r = 1;
    } catch (int code) {
        if (code & 1) {
            return code + eh_trace;
        }
        r = 2;
    }
    eh_may_throw(r);
    return r;
}

// 8: an exception that leaves the function terminates the program.
__declspec(dllexport) __declspec(noinline) int eh_noexcept(int x) noexcept {
    Tracer t(8);
    eh_may_throw(x);
    return eh_trace;
}

int main(int argc, char **) {
    int sum = eh_multi_cleanup(argc) + eh_branch_state(argc) + eh_loop(argc);
    sum += eh_prolog_helper(argc) + eh_guard(argc) + eh_catch_returns(argc);
    return sum + eh_catch_select(argc) + eh_noexcept(argc);
}
