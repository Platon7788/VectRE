/* bits.c — сдвиги, маски, popcount руками, ротации. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE unsigned popcount(unsigned x) {
    unsigned n = 0;
    while (x) {
        n += x & 1u;
        x >>= 1;
    }
    return n;
}

NOINLINE unsigned popcount_kernighan(unsigned x) {
    unsigned n = 0;
    while (x) {
        x &= x - 1;
        n++;
    }
    return n;
}

NOINLINE unsigned rotl(unsigned x, unsigned k) {
    k &= 31;
    return (x << k) | (x >> ((32 - k) & 31));
}

NOINLINE unsigned reverse_bits(unsigned x) {
    unsigned r = 0;
    int i;
    for (i = 0; i < 32; i++) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

NOINLINE int highest_bit(unsigned x) {
    int n = -1;
    while (x) {
        x >>= 1;
        n++;
    }
    return n;
}

NOINLINE unsigned extract(unsigned x, unsigned shift, unsigned width) {
    return (x >> shift) & ((1u << width) - 1u);
}

NOINLINE unsigned long long mix64(unsigned long long x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return x;
}

NOINLINE int is_pow2(unsigned x) {
    return x != 0 && (x & (x - 1)) == 0;
}

int main(int argc, char **argv) {
    unsigned n = (unsigned)argc;
    unsigned r = 0;
    (void)argv;
    r += popcount(n * 0x5555u);
    r += popcount_kernighan(n * 0xF0F0u);
    r += rotl(n, n + 3);
    r += reverse_bits(n);
    r += (unsigned)highest_bit(n * 1000u);
    r += extract(n * 0xABCDu, n, 4);
    r += (unsigned)mix64((unsigned long long)n * 12345u);
    r += (unsigned)is_pow2(n);
    return (int)r;
}
