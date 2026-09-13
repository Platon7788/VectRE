/* switch.c — плотный 0..9, разреженный, с проваливанием, диапазоны. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int dense(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    case 6: return 76;
    case 7: return 87;
    case 8: return 98;
    case 9: return 109;
    default: return -1;
    }
}

NOINLINE int sparse(int x) {
    switch (x) {
    case 1: return 1;
    case 100: return 2;
    case 1000: return 3;
    case 10000: return 4;
    case 100000: return 5;
    default: return 0;
    }
}

NOINLINE int fall(int x) {
    int r = 0;
    switch (x) {
    case 0: r += 1;
    case 1: r += 2;
    case 2: r += 4;
        break;
    case 3: r += 8;
    case 4: r += 16;
        break;
    default: r = -1;
    }
    return r;
}

NOINLINE int ranges(int x) {
    switch (x) {
    case 0: case 1: case 2: case 3:
        return 1;
    case 10: case 11: case 12: case 13: case 14:
        return 2;
    case 20: case 21:
        return 3;
    default:
        return 4;
    }
}

NOINLINE int chained(int x, int y) {
    switch (x) {
    case 0:
        switch (y) {
        case 0: return 1;
        case 1: return 2;
        default: return 3;
        }
    case 1:
        return y * 2;
    default:
        return y + x;
    }
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += dense(n + 3);
    r += sparse(n * 100);
    r += fall(n);
    r += ranges(n + 10);
    r += chained(n - 1, n);
    return r;
}
