/* fptr.c — таблица указателей на функции, вызов по индексу. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

typedef int (*op_fn)(int, int);

NOINLINE int op_add(int a, int b) { return a + b; }
NOINLINE int op_sub(int a, int b) { return a - b; }
NOINLINE int op_mul(int a, int b) { return a * b; }
NOINLINE int op_div(int a, int b) { return b ? a / b : 0; }
NOINLINE int op_mod(int a, int b) { return b ? a % b : 0; }
NOINLINE int op_and(int a, int b) { return a & b; }
NOINLINE int op_or(int a, int b) { return a | b; }
NOINLINE int op_xor(int a, int b) { return a ^ b; }

static const op_fn ops[8] = {
    op_add, op_sub, op_mul, op_div, op_mod, op_and, op_or, op_xor,
};

NOINLINE int apply(int idx, int a, int b) {
    return ops[idx & 7](a, b);
}

NOINLINE int apply_all(int a, int b) {
    int s = 0;
    int i;
    for (i = 0; i < 8; i++) s += ops[i](a, b);
    return s;
}

NOINLINE int apply_ptr(op_fn f, int a, int b) {
    return f(a, b);
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += apply(n, n + 10, n + 3);
    r += apply_all(n + 5, n + 2);
    r += apply_ptr(ops[(n + 1) & 7], n, n + 1);
    return r;
}
