; pushret.asm — trap_pushret, x64 (x86 — pushret.c, inline __asm).
;
; Ловушка: `push addr; ret` вместо `jmp addr`. Адрес продолжения кладётся
; на стек, и `ret` «возвращается» в него. Для дизассемблера `ret` — конец
; функции: продолжение `tail` никто не зовёт и никуда не прыгает, оно
; остаётся невидимым (или — хуже — становится «функцией», потому что его
; адрес взят как значение). Правильное чтение: `push imm; ret` — это `jmp`.
;
; Возвращает arg + 2.
;
; Смещения (листинг ml64 /Fl):
;   +0  48 8D 05 02 00 00 00 lea rax, [tail]   (RIP-относительно)
;   +7  50                   push rax
;   +8  C3                   ret
;   +9  8D 41 02             tail: lea eax, [rcx+2]
;   +C  C3                   ret

PUBLIC trap_pushret
_TEXT SEGMENT
trap_pushret PROC
    lea rax, tail
    push rax
    ret                    ; на самом деле jmp tail
tail:
    lea eax, [rcx+2]
    ret
trap_pushret ENDP
_TEXT ENDS
END
