// EH-FLOW E12: a branch that leaves a try body for the epilogue without the
// state store the other path makes. /O2 keeps the try's state on the skip
// path (nothing there can throw) and stores -1 only on the path through the
// body, so the two paths join with different states right before the head is
// restored. Built by cxx_exception_view_test/eh_merge.rs.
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

struct Source {
    virtual Tracer *make(int) = 0;
};

// The early leave: no source, nothing to do (the try's state stays on that
// path up to the epilogue).
__declspec(dllexport) __declspec(noinline) void eh_skip_try(Source *s, int x) {
    try {
        if (s != nullptr) {
            Tracer t(9);
            eh_may_throw(x);
            eh_trace = eh_trace + 1;
        }
    } catch (int e) {
        eh_trace = e;
        throw;
    }
}

struct Plain : Source {
    Tracer *make(int) override { return nullptr; }
};

int main(int argc, char **) {
    Plain p;
    eh_skip_try(argc > 5 ? &p : nullptr, argc);
    return eh_trace;
}
