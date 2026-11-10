/* frames.c — кадры больше страницы и _alloca: проба стека CRT.
 *
 * Кадр больше 4 КБ компилятор не открывает одним `sub esp, N`: он кладёт
 * размер в eax и зовёт пробу (`_chkstk` / `_alloca_probe` на x86 — она же и
 * опускает esp; `__chkstk` на x64 — только трогает страницы, `sub rsp, rax`
 * идёт за ней). `_alloca` на x86 зовёт выравнивающую пробу
 * (`_alloca_probe_16`). Массивы в кадре — ещё и куки /GS
 * (`__security_check_cookie`, `__report_gsfailure`). */

#include <malloc.h>

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

/* Две страницы локальных: одна проба, eax — константа. */
NOINLINE int two_pages(int n) {
    char buf[8192];
    int i;
    int s = 0;
    for (i = 0; i < (int)sizeof buf; i++) buf[i] = (char)(i * n);
    for (i = 0; i < (int)sizeof buf; i += 64) s += buf[i];
    return s;
}

/* Пять страниц int и доступ по индексу из аргумента — в кадре далеко от
 * адреса возврата. */
NOINLINE int many_pages(int n) {
    int a[5000];
    int i;
    for (i = 0; i < 5000; i++) a[i] = i ^ n;
    return a[(unsigned)n % 5000u] + a[4999] + a[0];
}

/* Кадр больше страницы и вызов из него: аргументы кладутся ниже пробы. */
NOINLINE int helper(const int *p, int k) {
    return p[k] * 3 + k;
}

NOINLINE int frame_then_call(int n) {
    int a[2048];
    int i;
    for (i = 0; i < 2048; i++) a[i] = i + n;
    return helper(a, n & 2047) + helper(a, 2047);
}

/* `_alloca` переменного размера: на x86 — выравнивающая проба. */
NOINLINE int dynamic(int n) {
    int count = (n & 63) + 8;
    int *p = (int *)_alloca(count * sizeof(int));
    int i;
    int s = 0;
    for (i = 0; i < count; i++) p[i] = i * n;
    for (i = 0; i < count; i++) s += p[i];
    return s;
}

/* `_alloca` и большой кадр вместе. */
NOINLINE int both(int n) {
    char buf[6000];
    int count = (n & 31) + 4;
    char *p = (char *)_alloca(count);
    int i;
    for (i = 0; i < count; i++) p[i] = (char)(i + n);
    for (i = 0; i < (int)sizeof buf; i++) buf[i] = p[i % count];
    return buf[n & 4095] + buf[5999] + p[0];
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += two_pages(n);
    r += many_pages(n);
    r += frame_then_call(n);
    r += dynamic(n);
    r += both(n);
    return r & 0xff;
}
