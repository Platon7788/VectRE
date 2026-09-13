/* structs.c — структуры по указателю, поля разных размеров. */

/* O1/O2 иначе встраивают всё в main, и функций для сверки не остаётся;
 * тело каждой функции при этом оптимизируется как обычно. */
#define NOINLINE __declspec(noinline)

struct point {
    int x;
    int y;
};

struct mixed {
    char tag;
    short count;
    int value;
    long long big;
    unsigned char flags;
};

struct node {
    int value;
    struct node *next;
};

NOINLINE int manhattan(const struct point *a, const struct point *b) {
    int dx = a->x - b->x;
    int dy = a->y - b->y;
    if (dx < 0) dx = -dx;
    if (dy < 0) dy = -dy;
    return dx + dy;
}

NOINLINE void fill(struct mixed *m, int seed) {
    m->tag = (char)seed;
    m->count = (short)(seed * 2);
    m->value = seed * 4;
    m->big = (long long)seed * 8;
    m->flags = (unsigned char)(seed & 7);
}

NOINLINE long long weigh(const struct mixed *m) {
    return m->tag + m->count + m->value + m->big + m->flags;
}

NOINLINE int chain_sum(const struct node *n) {
    int s = 0;
    while (n) {
        s += n->value;
        n = n->next;
    }
    return s;
}

NOINLINE struct point scale(struct point p, int k) {
    struct point q;
    q.x = p.x * k;
    q.y = p.y * k;
    return q;
}

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    struct point a, b, c;
    struct mixed m;
    struct node n1, n2, n3;
    (void)argv;
    a.x = n; a.y = n * 2;
    b.x = -n; b.y = n * 3;
    r += manhattan(&a, &b);
    fill(&m, n + 5);
    r += (int)weigh(&m);
    n1.value = n; n1.next = &n2;
    n2.value = n * 2; n2.next = &n3;
    n3.value = n * 3; n3.next = 0;
    r += chain_sum(&n1);
    c = scale(a, n + 1);
    r += c.x + c.y;
    return r;
}
