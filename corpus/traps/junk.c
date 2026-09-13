/* junk.c — trap_junk, x86 (x64 — junk.asm).
 *
 * Ловушка: мусор за безусловным переходом. За `jmp short live` лежат байты
 * `FF FF C3`: `FF FF` не декодируется, `C3` — ложный `ret`. Линейная
 * развёртка спотыкается и считает функцию оконченной; рекурсивный спуск
 * мусор не читает.
 *
 * Возвращает x + 4.
 *
 * Байты (x86): +0 8B 44 24 04 mov eax,[esp+4]; +4 EB 03 jmp +9;
 * +6 FF FF C3 db; +9 83 C0 04 add eax,4; +C C3 ret.
 */
#ifndef _M_IX86
#error "junk.c is the x86 half of the trap; x64 assembles junk.asm"
#endif

__declspec(noinline) __declspec(naked) int __cdecl trap_junk(int x) {
    __asm {
        mov eax, [esp + 4]
        jmp short live
        _emit 0xFF              ; недекодируемая пара
        _emit 0xFF
        _emit 0xC3              ; ложный ret
      live:
        add eax, 4
        ret
    }
}
