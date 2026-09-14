/* conv.c — соглашения x86 (stdcall/fastcall/cdecl), смешанные int/double,
 * неиспользуемые параметры, широкие возвраты, noreturn. На x64 __stdcall и
 * __fastcall игнорируются компилятором — все функции Win64. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int __stdcall std3(int a, int b, int c) {
    return a * b - c;
}

NOINLINE int __stdcall std1(int a) {
    return a + 11;
}

NOINLINE int __fastcall fast1(int a) {
    return a * 5;
}

NOINLINE int __fastcall fast3(int a, int b, int c) {
    return a + b * 3 + c * 7;
}

NOINLINE int __cdecl cdecl4(int a, int b, int c, int d) {
    return a - b + c - d;
}

NOINLINE double mixed(int a, double b, int c, double d) {
    return a * b + c * d;
}

NOINLINE int unused_second(int a, int b) {
    (void)b;
    return a + 1;
}

NOINLINE int unused_first(int a, int b) {
    (void)a;
    return b + 2;
}

NOINLINE long long wide(int a) {
    return (long long)a << 33;
}

NOINLINE short narrow(int a) {
    return (short)(a * 3);
}

NOINLINE char *ptr(char *p, int i) {
    return p + i;
}

NOINLINE void nothing(int *out, int v) {
    *out = v;
}

NOINLINE int seven(int a, int b, int c, int d, int e, int f, int g) {
    return a + b + c + d + e + f - g;
}

NOINLINE float single(float a, float b) {
    return a * b + 1.0f;
}

__declspec(noreturn) NOINLINE void die(int code) {
    volatile int *p = 0;
    *p = code;
    for (;;) {
    }
}

int main(int argc, char **argv) {
    int n = argc, r = 0;
    char buf[8] = "abcdefg";
    (void)argv;
    r += std3(n, n + 1, n + 2);
    r += std1(n);
    r += fast1(n);
    r += fast3(n, n + 1, n + 2);
    r += cdecl4(n, n + 1, n + 2, n + 3);
    r += (int)mixed(n, 1.5, n + 1, 2.5);
    r += unused_second(n, n + 1) + unused_first(n, n + 1);
    r += (int)(wide(n) >> 33);
    r += narrow(n);
    r += (int)(ptr(buf, n & 3) - buf);
    nothing(&r, r + 1);
    r += seven(n, n + 1, n + 2, n + 3, n + 4, n + 5, n + 6);
    r += (int)single((float)n, 2.0f);
    if (n > 1000) die(n);
    return r;
}
