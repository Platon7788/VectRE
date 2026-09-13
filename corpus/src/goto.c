/* goto.c — законный goto: выход на очистку, выход из вложенных циклов. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int with_cleanup(int a, int b) {
    int r = 0;
    int acquired = 0;
    if (a < 0) goto fail;
    acquired = 1;
    if (b < 0) goto cleanup;
    r = a * b;
cleanup:
    if (acquired) r += 1;
    return r;
fail:
    return -1;
}

NOINLINE int find_pair(const int *a, int n, int target) {
    int i, j;
    int found = -1;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (a[i] + a[j] == target) {
                found = i * 100 + j;
                goto done;
            }
        }
    }
done:
    return found;
}

NOINLINE int retry(int n) {
    int attempts = 0;
again:
    attempts++;
    n -= 2;
    if (n > 0 && attempts < 50) goto again;
    return attempts;
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    int a[6];
    int i;
    (void)argv;
    for (i = 0; i < 6; i++) a[i] = i * n;
    r += with_cleanup(n, n - 3);
    r += with_cleanup(-n, n);
    r += find_pair(a, 6, 5 * n);
    r += retry(n * 9);
    return r;
}
