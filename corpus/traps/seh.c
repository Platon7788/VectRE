/* seh.c — trap_seh: поток управления через исключение. Запись по нулевому
 * адресу возбуждает access violation; `__except(1)` его ловит, и функция
 * возвращает из обработчика. Нормального пути к `return x + 7` нет — он
 * ведёт только через таблицу областей SEH (x86: `__except_handler4` и
 * scope table в .rdata; x64: `.pdata`/`.xdata` и отдельный фильтр
 * `trap_seh$filt$0`). Дизассемблер видит `mov [0], 1`, за которым код,
 * куда никто не прыгает.
 *
 * Возвращает x + 7 (путь `return x` после `__try` недостижим).
 */
#define NOINLINE __declspec(noinline)

NOINLINE int trap_seh(int x) {
    __try {
        *(volatile int *)0 = 1;
    } __except (1) {
        return x + 7;
    }
    return x;
}
