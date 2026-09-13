; junk.asm — trap_junk, x64 (x86 — junk.c, inline __asm).
;
; Ловушка: мусор за безусловным переходом. После `jmp short live` лежат
; байты `FF FF C3`: `FF FF` не декодируется (`FF /7` не существует), `C3` —
; `ret`. Линейная развёртка спотыкается на `FF FF`, а потом видит `ret` и
; считает, что функция кончилась, — `add eax, 4` за ним для неё уже чужой
; код. Рекурсивный спуск мусор не читает: `jmp` уводит через него.
;
; Возвращает arg + 4.
;
; Смещения (листинг ml64 /Fl):
;   +0  8B C1      mov eax, ecx
;   +2  EB 03      jmp short +7
;   +4  FF FF C3   db — мусор
;   +7  83 C0 04   add eax, 4
;   +A  C3         ret

PUBLIC trap_junk
_TEXT SEGMENT
trap_junk PROC
    mov eax, ecx
    jmp short live
    db 0FFh, 0FFh, 0C3h    ; недекодируемая пара и ложный ret
live:
    add eax, 4
    ret
trap_junk ENDP
_TEXT ENDS
END
