// EH-FLOW E11: a C++ EH frame larger than a page. x86 cl allocates it with
// `mov eax, N; call __chkstk` after the registration, not `sub esp, N`; the
// destructor-bearing local in the try lies in that frame. Built by
// cxx_exception_view_test/eh_probe.rs.
#include <string.h>

extern "C" {
__declspec(dllexport) volatile int eh_input = 0;
__declspec(dllexport) volatile int eh_trace = 0;
}

__declspec(noinline) void eh_may_throw(int x) {
    if (x == eh_input + 1000) throw x;
    eh_trace = eh_trace + x;
}

struct Tracer {
    int tag;
    explicit Tracer(int t) : tag(t) { eh_trace = eh_trace * 3 + t; }
    ~Tracer() { eh_trace = eh_trace * 5 + tag; }
    Tracer(const Tracer &) = delete;
    Tracer &operator=(const Tracer &) = delete;
};

__declspec(noinline) void eh_fill(volatile char *p, int n) {
    for (int i = 0; i < n; ++i) p[i] = static_cast<char>(i + eh_trace);
}

// More than 4 KiB of locals: the probe allocates the frame.
__declspec(dllexport) __declspec(noinline) int eh_probe_frame(int x) {
    volatile char buffer[8192];
    eh_fill(buffer, x & 0x1fff);
    try {
        Tracer t(1);
        eh_may_throw(x);
        Tracer u(2);
        eh_may_throw(buffer[x & 0x1fff]);
    } catch (int e) {
        eh_trace = e;
        throw;
    }
    return buffer[0] + eh_trace;
}

int main(int argc, char **) { return eh_probe_frame(argc); }
