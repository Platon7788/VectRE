/* indirect.c — trap_indirect: вызов по таблице указателей. Четыре цели
 * лежат в константной таблице в .rdata, выбор — `x & 3`, вызов косвенный:
 * `call [tbl + ecx*4]` / `call rax`. Дизассемблер, идущий только по
 * прямым `call`, ни одной из четырёх функций не находит; они видны только
 * через таблицу, на которую указывает операнд.
 *
 * Возвращает tbl[x & 3](x): ind_a — x*2, ind_b — x+11, ind_c — x^0x55,
 * ind_d — x-3.
 */
#define NOINLINE __declspec(noinline)

typedef int (*ind_fn)(int);

NOINLINE int ind_a(int x) { return x * 2; }
NOINLINE int ind_b(int x) { return x + 11; }
NOINLINE int ind_c(int x) { return x ^ 0x55; }
NOINLINE int ind_d(int x) { return x - 3; }

static const ind_fn tbl[4] = { ind_a, ind_b, ind_c, ind_d };

NOINLINE int trap_indirect(int x) {
    return tbl[x & 3](x);
}
