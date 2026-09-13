; overlap.asm — trap_overlap, x64 (x86 — overlap.c, inline __asm).
;
; Ловушка: переход в середину инструкции. Байты `EB 01 | B8 | FF C0 | C3`:
; `jmp short $+3` перепрыгивает один байт `B8` — опкод `mov eax, imm32`,
; который никогда не исполняется. Линейная развёртка (objdump, любой
; дизассемблер «подряд») читает с `B8` пятибайтовый `mov eax, 0xC3C0FF..`
; и съедает и `inc eax`, и `ret`: функция для неё кончается где-то в
; следующей. Рекурсивный спуск идёт по `jmp` и видит `inc eax` по адресу
; +5 — блок, начинающийся внутри «инструкции», которой на самом деле нет.
;
; Возвращает arg + 1.
;
; Смещения (листинг ml64 /Fl, задача 6 B0):
;   +0  8B C1      mov eax, ecx
;   +2  EB 01      jmp short +5
;   +4  B8         db
;   +5  FF C0      inc eax
;   +7  C3         ret

PUBLIC trap_overlap
_TEXT SEGMENT
trap_overlap PROC
    mov eax, ecx
    jmp short $+3          ; в середину следующего «слова»: через байт B8
    db 0B8h                ; начало «mov eax, imm32», которое никогда не исполняется целиком
    inc eax                ; сюда прыгаем
    ret
trap_overlap ENDP
_TEXT ENDS
END
