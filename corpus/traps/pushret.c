/* pushret.c — trap_pushret, x86 (x64 — pushret.asm).
 *
 * Ловушка: `push offset tail; ret` вместо `jmp tail`. Для дизассемблера
 * `ret` — конец функции: продолжение `tail` никто не зовёт и никуда не
 * прыгает; оно либо невидимо, либо — хуже — становится «функцией», потому
 * что его адрес взят как значение. Правильное чтение: `push imm; ret` —
 * это `jmp imm`.
 *
 * Возвращает x + 2.
 *
 * Байты (x86): +0 8B 44 24 04 mov eax,[esp+4]; +4 68 imm32 push offset tail;
 * +9 C3 ret; +A 83 C0 02 tail: add eax,2; +D C3 ret.
 */
#ifndef _M_IX86
#error "pushret.c is the x86 half of the trap; x64 assembles pushret.asm"
#endif

__declspec(noinline) __declspec(naked) int __cdecl trap_pushret(int x) {
    __asm {
        mov eax, [esp + 4]
        push offset tail
        ret                     ; на самом деле jmp tail
      tail:
        add eax, 2
        ret
    }
}
