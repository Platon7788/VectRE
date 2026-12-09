// EH-FLOW E2 negatives (x86 only, inline asm): CRT helpers that break the
// register contract. Each function writes the EH state from a register that
// held a constant before a helper call; the call changes that register, so
// the state proof must not take the old constant. Never run: built for the
// state proof in cxx_exception_view_test/eh_states_neg.rs.
#include <stdlib.h>

extern "C" {
__declspec(dllexport) volatile int eh_trace = 0;
// The x86 stack probe: moves ESP down by EAX bytes.
void __cdecl _chkstk(void);
// Unsigned 64-bit divide and remainder: quotient in EDX:EAX, remainder in
// EBX:ECX, takes its four argument words off the stack.
void __cdecl _aulldvrm(void);
}

__declspec(noinline) void eh_may_throw(int x) {
    if (x == eh_trace + 1000) throw x;
    eh_trace = eh_trace + x;
}

struct Tracer {
    int tag;
    explicit Tracer(int t) : tag(t) { eh_trace = eh_trace * 3 + t; }
    ~Tracer() { eh_trace = eh_trace * 5 + tag; }
    Tracer(const Tracer &) = delete;
    Tracer &operator=(const Tracer &) = delete;
};

// EAX = 0 before the probe; the state store after it reads EAX.
__declspec(dllexport) __declspec(noinline) int eh_probe_clobber(int x) {
    Tracer t(1);
    eh_may_throw(x);
    __asm {
        xor eax, eax
        call _chkstk
        mov dword ptr [ebp-4], eax
    }
    eh_may_throw(x);
    return eh_trace;
}

// EBX = 0 before __aulldvrm; it returns the remainder's high word in EBX.
__declspec(dllexport) __declspec(noinline) int eh_divrem_clobber(int x) {
    Tracer t(2);
    eh_may_throw(x);
    __asm {
        xor ebx, ebx
        push 0
        push 3
        push 0
        push 7
        call _aulldvrm
        mov dword ptr [ebp-4], ebx
    }
    eh_may_throw(x);
    return eh_trace;
}

int main(int argc, char **) {
    return eh_probe_clobber(argc) + eh_divrem_clobber(argc);
}
