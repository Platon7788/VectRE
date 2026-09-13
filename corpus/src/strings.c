/* strings.c — свои strlen/strcpy/strcmp, без CRT. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

NOINLINE int my_strlen(const char *s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

NOINLINE char *my_strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != 0) {
    }
    return dst;
}

NOINLINE int my_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

NOINLINE int count_char(const char *s, char c) {
    int n = 0;
    for (; *s; s++) {
        if (*s == c) n++;
    }
    return n;
}

NOINLINE void to_upper(char *s) {
    for (; *s; s++) {
        if (*s >= 'a' && *s <= 'z') *s = (char)(*s - 'a' + 'A');
    }
}

NOINLINE int parse_int(const char *s) {
    int v = 0;
    int neg = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return neg ? -v : v;
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    char buf[32];
    const char *word = n > 1 ? argv[1] : "hello, world";
    r += my_strlen(word);
    my_strcpy(buf, "abcabc");
    r += my_strcmp(buf, word);
    r += count_char(buf, 'a');
    to_upper(buf);
    r += buf[n & 3];
    r += parse_int(n > 2 ? argv[2] : "-123");
    return r;
}
