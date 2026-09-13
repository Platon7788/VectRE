/* overlap.c — trap_overlap, x86 (x64 — overlap.asm).
 *
 * Ловушка: переход в середину инструкции. `jmp short past` перепрыгивает
 * байт `B8` — опкод `mov eax, imm32`, который никогда не исполняется.
 * Линейная развёртка читает с `B8` пятибайтовый `mov` и съедает `inc eax`
 * и `ret`; рекурсивный спуск идёт по `jmp` и видит `inc eax` — блок,
 * начинающийся внутри «инструкции», которой нет.
 *
 * Возвращает x + 1.
 *
 * Байты (x86): +0 8B 44 24 04 mov eax,[esp+4]; +4 EB 01 jmp +7; +6 B8 db;
 * +7 40 inc eax; +8 C3 ret.
 *
 * `naked`: тело — ровно то, что написано, без пролога и эпилога компилятора.
 */
#ifndef _M_IX86
#error "overlap.c is the x86 half of the trap; x64 assembles overlap.asm"
#endif

__declspec(noinline) __declspec(naked) int __cdecl trap_overlap(int x) {
    __asm {
        mov eax, [esp + 4]
        jmp short past          ; через байт B8
        _emit 0xB8              ; начало «mov eax, imm32», которое не исполняется
      past:
        inc eax                 ; сюда прыгаем
        ret
    }
}
