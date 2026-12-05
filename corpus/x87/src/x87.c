/* x87.c — floating point on the x87 stack (`cl /arch:IA32`, 32-bit).
 *
 * Every result goes through an integer or a memory cell in `main`, so the
 * program's exit code depends on all of them. */

#define NOINLINE __declspec(noinline)

typedef struct vec3 {
    float x, y, z;
} vec3;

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

NOINLINE int compare_le(double a, double b) {
    return (a <= b) + 2 * (a >= b) + 4 * (a == b) + 8 * (a != b);
}

NOINLINE int is_nan(double a) {
    return a != a;
}

NOINLINE double clamp(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

NOINLINE double newton_sqrt(double x) {
    double g = x / 2.0;
    int i;
    if (x <= 0.0) return 0.0;
    for (i = 0; i < 20; i++) g = (g + x / g) / 2.0;
    return g;
}

/* Conversions. */
NOINLINE double from_int(int n) { return n; }
NOINLINE double from_short(const short *p) { return *p; }
NOINLINE double from_i64(const __int64 *p) { return (double)*p; }
NOINLINE int to_int(double x) { return (int)x; }
NOINLINE __int64 to_i64(double x) { return (__int64)x; }
NOINLINE unsigned to_uint(double x) { return (unsigned)x; }
NOINLINE float narrow(double x) { return (float)x; }

/* `float` fields. */
NOINLINE float dot(const vec3 *a, const vec3 *b) {
    return a->x * b->x + a->y * b->y + a->z * b->z;
}

NOINLINE void scale(vec3 *v, float k) {
    v->x *= k;
    v->y *= k;
    v->z *= k;
}

NOINLINE void copy(vec3 *to, const vec3 *from) {
    to->x = from->x;
    to->y = from->y;
    to->z = from->z;
}

NOINLINE int below(const float *a, const float *b) {
    return *a < *b;
}

/* Moves only: nothing here computes. */
NOINLINE double pick(const double *p, int i) {
    return p[i];
}

NOINLINE double negated(const double *p) {
    return -*p;
}

static int calls;

NOINLINE int count(int by) {
    calls += by;
    return calls;
}

NOINLINE void touch(int by) {
    calls ^= by;
}

/* Values needed after a call. The compiler spills them to memory around a
 * function and keeps them on the x87 stack around its own `_ftol2`. */
NOINLINE double kept_under_double(const double *p) {
    return p[0] - pick(p, 1);
}

NOINLINE double kept_under_two(const double *p) {
    return pick(p, 2) - pick(p, 1) * pick(p, 0);
}

NOINLINE double kept_under_int(const double *p, int n) {
    return p[0] + count(n);
}

NOINLINE double kept_under_ftol(double x, double y) {
    return x + (int)y;
}

NOINLINE double kept_under_void(const double *p, int n) {
    double x = pick(p, 0);
    touch(n);
    return x;
}

NOINLINE double mixed(const double *p, int n) {
    double s = pick(p, 0);
    int i;
    for (i = 1; i < n; i++) s = s * 0.5 + pick(p, i);
    return s;
}

int main(int argc, char **argv) {
    double n = (double)argc;
    double a[4], r = 0.0;
    vec3 u, v;
    short sh = (short)(argc * 3);
    __int64 wide = (__int64)argc << 20;
    (void)argv;
    a[0] = n; a[1] = n * 1.5; a[2] = n * 2.5; a[3] = n * 0.25;
    u.x = (float)n; u.y = (float)(n * 0.5); u.z = (float)(n * 0.125);
    copy(&v, &u);
    scale(&v, 3.0f);
    r += average(a, 4) + hypot2(n, n + 1.0);
    r += compare(n, 2.5) + compare_le(n, 1.0) + is_nan(n / a[0]);
    r += clamp(n * 3.0, 1.0, 4.0) + newton_sqrt(n * 16.0);
    r += from_int(argc) + from_short(&sh) + from_i64(&wide);
    r += to_int(a[1]) + (double)to_i64(a[2]) + to_uint(a[3]) + narrow(a[1]);
    r += dot(&u, &v) + below(&u.x, &v.x) + negated(a);
    r += kept_under_double(a) + kept_under_two(a) + kept_under_int(a, argc);
    r += kept_under_ftol(a[1], a[2]) + kept_under_void(a, argc) + mixed(a, 4);
    return (int)r;
}
