// Authored /EHa case: MSVC must keep cleanup for a possible asynchronous
// exception. All normal data accesses are to this frame or the fixture's
// two volatile globals and require no opaque helper call.
extern "C" {
__declspec(dllexport) volatile unsigned eh_input = 7;
__declspec(dllexport) volatile unsigned eh_sink = 0;
}

struct Guard {
    volatile unsigned saved;
    __forceinline ~Guard() noexcept { eh_sink = saved; }
};

__declspec(dllexport) __declspec(noinline) unsigned eh_test_cleanup(unsigned seed) {
    unsigned answer;
    {
        Guard guard{seed};
        answer = eh_input ^ seed;
    }
    return answer + eh_sink;
}

int main(int argc, char **) {
    return static_cast<int>(eh_test_cleanup(static_cast<unsigned>(argc)));
}
