/* driver.c — main корпуса ловушек: зовёт каждую с аргументом из argc и
 * возвращает сумму. Ни одна ловушка не встраивается (`noinline`; асм-версии
 * не встраиваются и так), так что каждая — отдельная функция в PDB.
 *
 * Ожидаемые значения (n = argc):
 *   trap_overlap(n)      = n + 1
 *   trap_pushret(n + 1)  = n + 3
 *   trap_callpop(n + 2)  = n + 5
 *   trap_junk(n + 3)     = n + 7
 *   trap_flatten(n)      = 3n + 1
 *   trap_opaque(n)       = n + 5
 *   trap_seh(n)          = n + 7
 *   trap_indirect(n)     = tbl[n & 3](n)   (n = 1: ind_b(1) = 12)
 *   trap_vm(n)           = (n + 2) * 3
 * При argc = 1 сумма — 59: код выхода `traps-<arch>-Od.exe` без аргументов.
 */

int trap_overlap(int x);
int trap_pushret(int x);
int trap_callpop(int x);
int trap_junk(int x);
int trap_flatten(int x);
int trap_opaque(int x);
int trap_seh(int x);
int trap_indirect(int x);
int trap_vm(int x);

int main(int argc, char **argv) {
    int n = argc;
    int r = 0;
    (void)argv;
    r += trap_overlap(n);
    r += trap_pushret(n + 1);
    r += trap_callpop(n + 2);
    r += trap_junk(n + 3);
    r += trap_flatten(n);
    r += trap_opaque(n);
    r += trap_seh(n);
    r += trap_indirect(n);
    r += trap_vm(n);
    return r;
}
