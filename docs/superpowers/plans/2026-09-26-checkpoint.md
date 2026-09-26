# Чекпоинт 2026-09-26 — где мы, что в дереве, что дальше

Ветка `stage-quality-hardening`, HEAD `f83520e`, 157 коммитов сверх
`master`, ничего не запушено. Правило владельца: **агенты строго по
одному** (память `feedback-subagents-sequential`), тяжёлые гейты — по
одному.

## Незакоммиченное в дереве — R8 (интеграция отмены rdex), остановлен посреди

Агент R8 остановлен на шаге «cached branch restructure». Его WIP целиком
в рабочем дереве, чужих правок там нет:

- новые: `crates/vect-image/src/cancel.rs`, `crates/vect-image/tests/cancel_test.rs`,
  `crates/vect-db/src/cancel.rs`, `crates/vect-db/tests/rdex_cancel_test.rs`;
- правки: `vect-image/src/{lib,pe,seeds,minidump}.rs`,
  `vect-db/src/{lib,facts_query,layout_query,queries}.rs`, `vect-db/Cargo.toml`,
  `vect-analysis/src/{discovery,lib}.rs`, `vect-project/src/lib.rs` +
  `tests/function_index_test.rs`, `vect-ui/src/{app,worker,sample_probe}.rs`,
  `docs/superpowers/plans/2026-09-24-rdex-integration.md` (+100 строк плана),
  `Cargo.lock` (дрейф от `../remu64`).
- Пин фасада уже `FACTS_VERSION == 11` (`vect-image/src/lib.rs`): 9 = R8
  (опубликован, `refs/facts/published` = d06115e), 10 = FACADE3 additive,
  11 = breaking `demangle::Demangled #[non_exhaustive]` — оба с локального
  `main` remu64 (da122f5), ещё не опубликованы.

**Следующий шаг:** новый агент продолжает R8 с этого WIP (не с нуля): прочитать
раздел «R8 (отмена)» в `2026-09-24-rdex-integration.md` (строка ~807 и
новые 100 строк), `git diff`, довести: `_with`-двери через фасад, отказ rdex
= отмена salsa (не мемоизировать), закрытие вкладки/выход < ~100 мс, P7.4
(FunctionMap как salsa input) если чисто; тесты `vect-image`, `vect-db`,
`vect-ui`, clippy, гейты по одному: corpus (discovery не меняется),
incremental, memory, mirror. Коммит `Cargo.lock` — вместе с R8. Отдельным
шагом: `rdex_gap` → `rdex::facts::demangle` (R18 закрыт блоком 10).

## Очередь после R8 (по одному)

1. ~~**BD-11 — память декомпиляции по клику**~~ — сделано 2026-09-26:
   200 кликов по combase держали 1,76 ГБ, теперь 0,22–0,28 ГБ, плато на
   1 000 кликах (рабочий набор L2 + вытеснение между заданиями воркера,
   межфункциональные рёбра только через L1 `caller_sites`). Хвосты
   BD-11b (переходный пик клика ~1,2 ГБ), BD-11c (MCP), BD-11d
   (фрагментация) — в `2026-09-23-quality-hardening.md`, раздел BD в
   `docs/architecture/2026-09-25-memory-model.md`.
2. ☑ **egui-prof вместо puffin** (сделано 2026-09-26): F11 — окно «Профайлер»
   (`crates/vect-ui/src/profiling.rs`), зоны в `vect-db` и воркере, замки
   пула на `prof_core::sync`, учёт памяти `prof-alloc` (выключен, флажок в
   окне / `VECTRE_PROF_ALLOC`), `prof-shm` (`VECTRE_PROF_SHM`), `vectre
   --prof`. Как профилировать и замеры — `docs/profiling.md`; хвосты — PR-*
   в `2026-09-23-quality-hardening.md`.
3. **Окно «Проект»: родное перетаскивание** — egui-custom-mods добавил
   `TableConfig::{drag_rows, accept_drops, drop_highlight, …}` и то же в
   vtree (их `74c2b16`); у нас пока самодельное с подсветкой всей панели
   (`crates/vect-ui/src/project_hub/`).
4. **Ревью всей ветки** (одним агентом, только чтение) → `cargo xtask check`
   + `cargo xtask gates` по одному → ручная проверка UI владельцем → сводка
   «ID → статус» → merge в `master`; push только с согласия владельца.
5. **Псевдокод P0 остаток** (`docs/architecture/2026-09-25-decompiler-review.md`):
   DQ-4 (ветки `switch` `luaV_execute` печатаются `return v153`), DQ-3
   (C-AST со своим интерпретатором; `emit_piece` печатает только младшую
   половину на x64), DQ-5 (~1110 функций вне верхних оракулов), затем P1
   (DQ-6..13: протяжка выражений, свёртка констант, идиомы, прототипы,
   типы, SAILR/`for`), DQ-10 (раздутые сигнатуры → большинство новых
   `done=false`), DQ-22 (заглушки внешних вызовов в oracle3).

## Хвосты завершённых сегодня работ (не потеряны — записаны)

- **noreturn** (`761e23f`, `8eb5417`, `c50acaf`): discovery ещё на старой
  модели fall-through; `call reg` на импорт и импорт по ординалу не
  распознаются; нужен запрос rdex на `read_unwind_info` /
  `identify_handler_by_code` / `HandlerKind` в фасаде (для /GS-only).
- **Листинг** (`d82df4b`, `31b0875`): A/C/U — дизайн MK-1..7 в плане;
  `.pdata` begin/end не в DATA XREF (ломало chained fragments);
  UNWIND_INFO в дампах не показан.
- **Out-of-SSA** (`c15f791`, `53d13e1`, `92dd69c`): `done=false` вырос
  (115→302 на x64-O2) — честные диагностики, корень DQ-10.
- **Память** (`c1a075c`, `6623881`, `f83520e`): BD-12..16 — 10^6 функций
  (цель < 1 КБ/фн, L1 в хранилище проекта), возобновляемый автоанализ,
  гейт на синтетике 10^5/10^6, перекрытые CFG в обфусцированном коде.
- **Прочее**: 13 каталогов в `target/` от параллельных агентов — удалить
  лишние после слияния; внешние: remu64 запросы R13–R18, Grok (корпус
  сигнатур), egui-custom-mods (`VECTRE-FEEDBACK.md`).

## Сделано за 25–26.09 (коммиты)

Поиск/тулбар `53329c8` `048c36c`; листинг как IDA `f94dd4f` `1aaaa8a`
`d82df4b` `50512f3` `31b0875`; окно проектов `0734c01` `2f55a98`; разбор
декомпилятора `9cd00e2`; DQ-2 `0ec89ad`; noreturn `761e23f` `8eb5417`
`c50acaf`; пин rdex 9 `bbb27df`; консоль/vtable `ab311b8`; out-of-SSA
`c15f791` `53d13e1` `92dd69c`; хук паники в тестах `4b2f57d`; память
16.5 ГБ → 0.56 ГБ `c1a075c` `6623881` `f83520e`.
