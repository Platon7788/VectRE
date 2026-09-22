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

## Часть D — пул и кадр (D1, 2026-09-22)

### D1 — воркеры считают параллельно

Проблема до D1: `handle_job` брал `opened.lock()` и держал мьютекс на всё
время salsa-запроса (`snapshot`, `ListingChunk`, `Xrefs`, `Search`). Пул из
2–8 воркеров сериализовался: пока один считал snapshot, остальные ждали на
входе в свои jobы. «2–8 воркеров» существовало только в тестах на inbox.

Что сделано:
- `Opened: #[derive(Clone)]` — `Database` уже `Clone` (salsa storage/pages —
  `Arc`), `ImageInput` — интернированный id, `String`/`u32` — очевидно.
- `slot_of(opened, image_id) -> Option<Opened>` — клон под кратким захватом.
- 4 горячие точки (`Snapshot`/`ListingChunk`/`Xrefs`/`Search`) переписаны:
  `let map = opened.lock(); map.get()…` → `match slot_of(opened, id) { … }`.
  Мьютекс держится микросекунды на клон, salsa-запрос идёт на клоне.
- Тест `slot_of_returns_an_independent_snapshot`: подтверждает, что клон
  переживает удаление записи из карты — независимый снапшот.

Замер (opt-in бенч `parallel_pool_speedup_bench`, `--release --ignored`):

| Замер | 16 full snapshots на `lua-x64-O2.exe` |
| --- | ---: |
| serial (модель до D1) | 729.5 ms |
| parallel (пул после D1) | 165.5 ms |
| **speedup** | **4.41×** (потолок 8× на 8 воркерах) |

Условия. Два изолированных `Worker`а с независимыми DB (иначе salsa-кэши
второго замера видят результаты первого — 41× «speedup» тому пример).
Full-snapshots (не light), иначе salsa lookup дешевле оверхеда канала.
Обе стороны стартуют с холодных кэшей на одном и том же наборе адресов.

4.41× ниже потолка 8× — часть работы шарится между jobами (общие `signature`
подзапросы, memoized), пул проглотил их одним потоком, остальные ждали.
Это ожидаемо; для UI-нагрузки (несколько параллельных `Snapshot`/`Search`)
выигрыш ≥ 2× уже перекрывает то, ради чего 4-worker пул существует.

Ссылки:
- Тест `slot_of_returns_an_independent_snapshot` — `crates/vect-ui/src/worker.rs`.
- Бенч `parallel_pool_speedup_bench` — там же (запуск в комментарии наверху).
