/* callpop.c — trap_callpop, x86 (x64 — callpop.asm).
 *
 * Ловушка: `call $+5; pop eax` — get-PC, после которого цель вычисляется
 * арифметикой и берётся косвенным `jmp eax`. Для обнаружения функций
 * `call` в следующую инструкцию выглядит как вызов функции `here`, которой
 * нет; для CFG `jmp eax` — косвенный переход без цели, и настоящее
 * продолжение (`here + 8`) остаётся вне графа. Два байта `CC` перед целью —
 * мусор для линейного чтения.
 *
 * Возвращает x + 3.
 *
 * Байты (x86): +0 8B 4C 24 04 mov ecx,[esp+4]; +4 E8 00000000 call here;
 * +9 58 here: pop eax; +A 83 C0 08 add eax,8; +D FF E0 jmp eax; +F CC CC db;
 * +11 8D 41 03 lea eax,[ecx+3]; +14 C3 ret.
 *
 * `add eax, 8` выписан байтами: встроенный ассемблер волен выбрать
 * пятибайтовую форму `05 imm32`, а смещение цели считается от трёхбайтовой.
 */
#ifndef _M_IX86
#error "callpop.c is the x86 half of the trap; x64 assembles callpop.asm"
#endif

__declspec(noinline) __declspec(naked) int __cdecl trap_callpop(int x) {
    __asm {
        mov ecx, [esp + 4]
        call here               ; E8 00000000 — в следующую инструкцию
      here:
        pop eax                 ; eax = адрес here
        _emit 0x83              ; add eax, 8 — here + 8 = цель
        _emit 0xC0
        _emit 0x08
        jmp eax
        _emit 0xCC              ; мусор: сюда никто не приходит
        _emit 0xCC
        lea eax, [ecx + 3]      ; here + 8
        ret
    }
}
