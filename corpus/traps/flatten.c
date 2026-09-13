/* flatten.c — trap_flatten: уплощённый поток управления (control-flow
 * flattening). Вместо прямой последовательности — `for (;;) switch (state)`
 * с шестью состояниями, где порядок исполнения задаётся переменной `state`,
 * а не расположением кода: 0 → 3 → 2 → 5 → 1 → 4. Структурный анализ видит
 * один диспетчер (таблица переходов: MSVC /Od делает её из шести `case` на
 * обеих архитектурах) и шесть веток обратно к нему; настоящая
 * последовательность восстанавливается только по значениям `state`.
 *
 * Вычисляет x*3 + 1: acc = x; t = acc*2; acc += t; t = 1; acc += t;
 * return acc.
 */
#define NOINLINE __declspec(noinline)

NOINLINE int trap_flatten(int x) {
    int state = 0;
    int acc = 0;
    int t = 0;
    for (;;) {
        switch (state) {
        case 0:
            acc = x;
            state = 3;
            break;
        case 1:
            acc = acc + t;
            state = 4;
            break;
        case 2:
            acc = acc + t;
            state = 5;
            break;
        case 3:
            t = acc * 2;
            state = 2;
            break;
        case 4:
            return acc;
        case 5:
            t = 1;
            state = 1;
            break;
        default:
            return -1;
        }
    }
}
