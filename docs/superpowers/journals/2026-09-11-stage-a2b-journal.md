# Журнал стадии A2b

План: [`docs/superpowers/plans/2026-09-11-stage-a2b-coverage.md`](../plans/2026-09-11-stage-a2b-coverage.md)

Рабочий журнал исполнения. Пишется по ходу дела: находки, решения и их
цена — тогда, когда они приняты, а не задним числом.

---

шаг 1: 139 тестов × 32 состояния, расхождений нет

---

## Перепись до A2b (задача 2)

`cargo run -q -- census C:\Windows\System32\kernel32.dll --top 15`:

```
C:\Windows\System32\kernel32.dll: 64-bit, 2602 функций, 25617 блоков, 125599 инструкций
  поднято 95.72% (честно 120227, INTRINSIC 0 = 0.00%), отказов 5372
  отказы по кодировке:
    Movups_xmmm128_xmm                          1050   0.84%
    Mov_r64_rm64                                 792   0.63%
    Xorps_xmm_xmmm128                            533   0.42%
    Movups_xmm_xmmm128                           356   0.28%
    Mulsd_xmm_xmmm64                             186   0.15%
    Movaps_xmm_xmmm128                           179   0.14%
    Cmove_r32_rm32                               151   0.12%
    Sbb_r32_rm32                                 140   0.11%
    Movdqu_xmmm128_xmm                           134   0.11%
    Setne_rm8                                    120   0.10%
    Addsd_xmm_xmmm64                             112   0.09%
    Mov_r32_rm32                                 108   0.09%
    Cmovne_r32_rm32                               86   0.07%
    Movsd_xmm_xmmm64                              84   0.07%
    Cmovne_r64_rm64                               69   0.05%
```

`cargo run -q -- census C:\Windows\SysWOW64\wintrust.dll --top 15`:

```
C:\Windows\SysWOW64\wintrust.dll: 32-bit, 925 функций, 12421 блоков, 68577 инструкций
  поднято 97.33% (честно 66744, INTRINSIC 0 = 0.00%), отказов 1833
  отказы по кодировке:
    Leaved                                       450   0.66%
    Stosd_m32_EAX                                193   0.28%
    Movlpd_m64_xmm                               152   0.22%
    Sbb_r32_rm32                                 112   0.16%
    Xorps_xmm_xmmm128                            111   0.16%
    Imul_r32_rm32_imm8                            97   0.14%
    Movsd_m32_m32                                 93   0.14%
    Cmovne_r32_rm32                               79   0.12%
    Cmove_r32_rm32                                73   0.11%
    Mov_rm32_r32                                  58   0.08%
    Mul_rm32                                      52   0.08%
    Mov_EAX_moffs32                               50   0.07%
    Mov_moffs32_EAX                               46   0.07%
    Setne_rm8                                     26   0.04%
    Sete_rm8                                      24   0.03%
```

Пятёрка образов ворот стадии (по данным `census`, `--top 0`):

| образ | бит | функций | блоков | инстр. | поднято | INTRINSIC | отказов |
|---|---|---|---|---|---|---|---|
| `System32\notepad.exe` | 64 | 451 | 6408 | 37440 | 95.60% | 0.00% | 1646 |
| `System32\kernel32.dll` | 64 | 2602 | 25617 | 125599 | 95.72% | 0.00% | 5372 |
| `System32\wintrust.dll` | 64 | 1571 | 16092 | 87605 | 97.23% | 0.00% | 2427 |
| `SysWOW64\wintrust.dll` | 32 | 925 | 12421 | 68577 | 97.33% | 0.00% | 1833 |
| `SysWOW64\notepad.exe` | 32 | 259 | 3773 | 26170 | 95.62% | 0.00% | 1146 |

Ворота стадии — 99%; сейчас худшая доля 95.60% (`System32\notepad.exe`). Тест
`the_stage_gate_is_99_percent_on_every_sample` остаётся `#[ignore]`.
