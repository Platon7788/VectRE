/* A local stack slot shared by the normal path and an x86 SEH handler. */
#include <excpt.h>

__declspec(noinline) int structured(const int *input) {
    volatile int seen = 7;
    __try {
        seen = seen + *input;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        seen = -1;
    }
    return seen;
}

int main(void) {
    int value = 3;
    return structured(&value) != 10;
}
