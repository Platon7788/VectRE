/* arrays.c — индексация, сумма, поиск, двумерный массив. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int sum(const int *a, int n) {
    int s = 0;
    int i;
    for (i = 0; i < n; i++) s += a[i];
    return s;
}

NOINLINE int find(const int *a, int n, int key) {
    int i;
    for (i = 0; i < n; i++) {
        if (a[i] == key) return i;
    }
    return -1;
}

NOINLINE int max_of(const int *a, int n) {
    int m = a[0];
    int i;
    for (i = 1; i < n; i++) {
        if (a[i] > m) m = a[i];
    }
    return m;
}

NOINLINE void fill_squares(int *a, int n) {
    int i;
    for (i = 0; i < n; i++) a[i] = i * i;
}

NOINLINE void reverse(int *a, int n) {
    int i = 0;
    int j = n - 1;
    while (i < j) {
        int t = a[i];
        a[i] = a[j];
        a[j] = t;
        i++;
        j--;
    }
}

NOINLINE int trace(int m[4][4]) {
    int s = 0;
    int i;
    for (i = 0; i < 4; i++) s += m[i][i];
    return s;
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    int a[16];
    int m[4][4];
    int i, j;
    (void)argv;
    fill_squares(a, 16);
    r += sum(a, 16);
    r += find(a, 16, n * n);
    r += max_of(a, n + 3);
    reverse(a, 16);
    r += a[n];
    for (i = 0; i < 4; i++)
        for (j = 0; j < 4; j++)
            m[i][j] = i * n + j;
    r += trace(m);
    return r;
}
