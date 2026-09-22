# ida-parity — журнал

План: `docs/superpowers/plans/2026-09-18-ida-parity.md`.
Прогресс/тикет: `.superpowers/sdd/2026-09-18-ida-parity/progress.md`.

## Часть C — семена функций (C1–C5, 2026-09-21 … 2026-09-22)

Замер `xtask functions-audit` после C1-C4 (C5 добавил сам инструмент):

| Образ | `pdata` | `ours` | `missing_pdata` | dangling | padded |
| --- | ---: | ---: | ---: | ---: | ---: |
| `corpus/build/lua-x64-O2.exe` | 1065 | 821 | 0 | 0 | 0 |
| `corpus/build/calls-x64-Od.exe` | 28 | 72 | 0 | 0 | 0 |
| `target/release/vectre.exe` | 13 883 | 15 106 | 0 | 10 | 10 |

Ссылки:
- **pdata** — записей в директории исключений (включая `UNW_FLAG_CHAININFO`-фрагменты).
- **ours** — что нашла discovery (`vect_db::queries::functions`): entry, exports, `rdex::pe_seeds` (C3), не-фрагментные `.pdata`-старты (C4), `data_pointer_seeds` (C2), плюс всё, до чего дотянулся обход по `call`/`jmp`/таблицам указателей (C1).
- **missing_pdata** — сколько **не-фрагментных** `.pdata`-стартов не попали в `ours`; в идеале 0 (после C4 так и есть на корпусе).
- **dangling** — сколько уникальных исполняемых адресов в `.rdata`/`.rodata`/`.data.rel.ro` не имеют функции у нас; на `vectre.exe` — 10 адресов, **все с паддингом** (перед ними `int3`/`ret`/`nop`/хвост `ud2`), т.е. реальные пропущенные функции. IDA на этом же бинаре — ~14 765 функций; наш счёт 15 106 (плюс thunks/wrappers, минус эти 10 dangling).

### Что закрыто

- **C1** (commit `40a76c7`) — `pointer_table` пропускает целые слоты, Rust-vtable методы за `size`/`align` теперь сеются.
- **C2** (commits `76bab2f`, `e79b6ef`) — `data_pointer_seeds` + фильтр по prologue-байту, sweep только `.rdata`-подобных секций.
- **C3** (commit `74c357b`) — семена из таблиц загрузчика через `rdex::pe_seeds` (TLS/CFG/EH-cont/long-jump/SEH/scope funclets).
- **C4** (commit `c8553c0`) — фрагменты `UNW_FLAG_CHAININFO` — chunks родителя, не функции. lua-x64-O2: 1233 → 821 функций, PDB match 99.4 %, extras 456 → 49.
- **C5** (commit сейчас) — `xtask functions-audit` + этот журнал.

### Открытые вопросы

- 10 dangling на `vectre.exe` — real functions мы упускаем (`0x1401646A0`… область, вероятно виртуальные методы за неотслеженным `.rdata`-массивом; посмотреть, есть ли ещё паттерн). Не блокер этапа; можно поймать отдельным C6, если появится.
- 5 из 777 real PDB на lua-x64-O2 потеряны как следствие C4 — тонкий tuning `chain_parent` (например, `is_code` фрагмента, если он не в теле родителя) — оставлено на будущее.
