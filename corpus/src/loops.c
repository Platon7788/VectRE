/* loops.c — while/do/for, break/continue, вложенные циклы. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int sum_to(int n) {
    int s = 0;
    int i = 0;
    while (i < n) {
        s += i;
        i++;
    }
    return s;
}

NOINLINE int count_down(int n) {
    int steps = 0;
    do {
        steps++;
        n -= 3;
    } while (n > 0);
    return steps;
}

NOINLINE int product(int n) {
    int p = 1;
    int i;
    for (i = 1; i <= n; i++) p *= i;
    return p;
}

NOINLINE int first_over(int n, int limit) {
    int i;
    int acc = 0;
    for (i = 0; i < n; i++) {
        acc += i * i;
        if (acc > limit) break;
    }
    return i;
}

NOINLINE int sum_odd(int n) {
    int s = 0;
    int i;
    for (i = 0; i < n; i++) {
        if ((i & 1) == 0) continue;
        s += i;
    }
    return s;
}

NOINLINE int grid(int w, int h) {
    int s = 0;
    int y, x;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            if (x == y) continue;
            s += x * y;
        }
    }
    return s;
}

NOINLINE int collatz(int n) {
    int steps = 0;
    while (n != 1 && steps < 1000) {
        if (n & 1) n = 3 * n + 1;
        else n /= 2;
        steps++;
    }
    return steps;
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += sum_to(n * 5);
    r += count_down(n * 7);
    r += product(n + 3);
    r += first_over(n * 10, 50);
    r += sum_odd(n * 6);
    r += grid(n + 2, n + 3);
    r += collatz(n + 6);
    return r;
}
