/* recursion.c — факториал, Фибоначчи, взаимная рекурсия. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int factorial(int n) {
    if (n <= 1) return 1;
    return n * factorial(n - 1);
}

NOINLINE int fib(int n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

int is_odd(int n);

NOINLINE int is_even(int n) {
    if (n == 0) return 1;
    return is_odd(n - 1);
}

NOINLINE int is_odd(int n) {
    if (n == 0) return 0;
    return is_even(n - 1);
}

NOINLINE int ackermann(int m, int n) {
    if (m == 0) return n + 1;
    if (n == 0) return ackermann(m - 1, 1);
    return ackermann(m - 1, ackermann(m, n - 1));
}

NOINLINE int gcd(int a, int b) {
    if (b == 0) return a;
    return gcd(b, a % b);
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += factorial(n + 4);
    r += fib(n + 10);
    r += is_even(n * 5);
    r += is_odd(n * 5 + 1);
    r += ackermann(2, n);
    r += gcd(n * 12, n * 18);
    return r;
}
