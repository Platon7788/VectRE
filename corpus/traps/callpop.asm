; callpop.asm — trap_callpop, x64 (x86 — callpop.c, inline __asm).
;
; Ловушка: `call $+5; pop rax` — классический способ узнать собственный
; адрес (get-PC), после которого цель вычисляется арифметикой и берётся
; косвенным `jmp rax`. Для обнаружения функций `call` в следующую же
; инструкцию выглядит как вызов функции `here` — которой нет; для CFG
; `jmp rax` — косвенный переход без цели, и настоящее продолжение
; (`here + 8`) остаётся вне графа. Байт `CC` между `jmp` и целью — мусор,
; чтобы линейное чтение ещё и упёрлось в `int3`.
;
; Возвращает arg + 3.
;
; Смещения (листинг ml64 /Fl):
;   +0  E8 00 00 00 00   call here   (= $+5)
;   +5  58               here: pop rax
;   +6  48 83 C0 08      add rax, 8
;   +A  FF E0            jmp rax     (→ here + 8 = +D)
;   +C  CC               db — мусор
;   +D  8D 41 03         lea eax, [rcx+3]
;   +10 C3               ret

PUBLIC trap_callpop
_TEXT SEGMENT
trap_callpop PROC
    call here              ; E8 00000000 — в следующую инструкцию
here:
    pop rax                ; rax = адрес here
    add rax, 8             ; here + 8 = цель
    jmp rax
    db 0CCh                ; мусор: сюда никто не приходит
    lea eax, [rcx+3]       ; here + 8
    ret
trap_callpop ENDP
_TEXT ENDS
END
