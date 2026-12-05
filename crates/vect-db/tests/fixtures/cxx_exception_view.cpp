// Authored regression: real MSVC x86 FuncInfo with typed and catch-all clauses.
__declspec(noinline) int choose_value(int x) {
    if (x == 0) throw 19;
    if (x == 1) throw 'x';
    return x + 7;
}

__declspec(dllexport) __declspec(noinline) int eh_test_catch(int x) {
    try {
        return choose_value(x);
    } catch (int value) {
        return value + 1;
    } catch (...) {
        return 2;
    }
}

__declspec(dllexport) __declspec(noinline) int eh_test_plain(int x) {
    return x ^ 29;
}

int main(int argc, char **) {
    return eh_test_plain(argc);
}
