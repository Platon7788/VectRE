/* calls.c — функции с 0–6 аргументами, возврат int / long long / char,
 * callee-saved регистры под нагрузкой. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int zero(void) {
    return 42;
}

NOINLINE int one(int a) {
    return a * 3;
}

NOINLINE int two(int a, int b) {
    return a * b + 1;
}

NOINLINE long long three(int a, int b, int c) {
    return (long long)a * b * c + 0x100000000LL;
}

NOINLINE int four(int a, int b, int c, int d) {
    return a + b * 2 + c * 3 + d * 4;
}

NOINLINE char five(int a, int b, int c, int d, int e) {
    return (char)('a' + (a + b + c + d + e) % 26);
}

NOINLINE long long six(int a, int b, int c, int d, int e, int f) {
    long long s = 0;
    s += (long long)a * b;
    s += (long long)c * d;
    s += (long long)e * f;
    return s;
}

NOINLINE int busy(int a, int b) {
    int x = one(a);
    int y = two(a, b);
    int z = four(a, b, x, y);
    /* x, y, z живут через вызовы: компилятор кладёт их в callee-saved. */
    return x + y + z + one(z) + two(x, y);
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += zero();
    r += one(n);
    r += two(n, n + 1);
    r += (int)three(n, n + 1, n + 2);
    r += four(n, n + 1, n + 2, n + 3);
    r += five(n, n + 1, n + 2, n + 3, n + 4);
    r += (int)six(n, n + 1, n + 2, n + 3, n + 4, n + 5);
    r += busy(n, n + 7);
    return r;
}
