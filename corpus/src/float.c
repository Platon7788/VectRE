/* float.c — double-арифметика и сравнения. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE double average(const double *a, int n) {
    double s = 0.0;
    int i;
    for (i = 0; i < n; i++) s += a[i];
    return n ? s / n : 0.0;
}

NOINLINE double hypot2(double x, double y) {
    return x * x + y * y;
}

NOINLINE int compare(double a, double b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

NOINLINE double clamp(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

NOINLINE double poly(double x) {
    return ((2.0 * x + 3.0) * x - 5.0) * x + 7.0;
}

NOINLINE double newton_sqrt(double x) {
    double g = x / 2.0;
    int i;
    if (x <= 0.0) return 0.0;
    for (i = 0; i < 20; i++) g = (g + x / g) / 2.0;
    return g;
}

int main(int argc, char **argv) {
    double n = (double)argc;
    double a[4];
    double r = 0.0;
    (void)argv;
    a[0] = n; a[1] = n * 1.5; a[2] = n * 2.5; a[3] = n * 0.25;
    r += average(a, 4);
    r += hypot2(n, n + 1.0);
    r += compare(n, 2.5);
    r += clamp(n * 3.0, 1.0, 4.0);
    r += poly(n);
    r += newton_sqrt(n * 16.0);
    return (int)r;
}
