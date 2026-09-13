/* cond.c — цепочки if/else, && и ||. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int sign(int x) {
    if (x < 0) return -1;
    else if (x == 0) return 0;
    else return 1;
}

NOINLINE int classify(int x) {
    if (x < 10) return 1;
    else if (x < 100) return 2;
    else if (x < 1000) return 3;
    else return 4;
}

NOINLINE int in_range(int x, int lo, int hi) {
    if (x >= lo && x <= hi) return 1;
    return 0;
}

NOINLINE int either(int a, int b, int c) {
    if (a == 0 || b == 0 || c == 0) return 1;
    return 0;
}

NOINLINE int both_or_neither(int a, int b) {
    if ((a > 0 && b > 0) || (a <= 0 && b <= 0)) return 1;
    return 0;
}

NOINLINE int nested(int a, int b) {
    if (a > 0) {
        if (b > 0) return a + b;
        else return a - b;
    } else {
        if (b > 0) return b - a;
        else return -a - b;
    }
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += sign(n - 2);
    r += classify(n * 37);
    r += in_range(n, 1, 8);
    r += either(n, n - 1, n - 2);
    r += both_or_neither(n, n - 3);
    r += nested(n - 1, n - 2);
    return r;
}
