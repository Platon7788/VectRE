# Журнал: stage-cleanup (2026-09-18)

## Зачем
После закрытия E2+E3 (`e54e0f8`) в `master` вошло ~60 UI-коммитов без spec/plan/journal
(автор «Oleksandr» + PR #1–#5 «Cursor Agent», 17–18.09). С `8a9bb21` ворота были красные:
никто не гонял `fmt --check` и `clippy -D warnings` — агент гонял только `cargo test -p vect-ui`.
Правки делались Python-скриптами построчной замены (`_t*.py` в корне), которые осиротили
doc-комментарии (`vect-project`), сняли `#[test]` с `tiles::default_tree_json_roundtrips`
(`7e1a46c`) и переписали 52 tracked-файла в CRLF (`ee1810a` — 7 реальных строк + ~2100 EOL).

План: `docs/superpowers/plans/2026-09-18-stage-cleanup.md` (таблица Findings F1–F9).

## Что сделано (6 коммитов, по одной причине на коммит)
| Коммит | Что |
|---|---|
| `3f47836` | `AGENTS.md`, `DOREALIZATSIYA.md`, `.claude/skills/xflow-change`, план — в репо; `.grok/ _grok/ .zed/ openspec/` — в ignore; `_t*` уже были удалены владельцем |
| `8dd1efe` | `.gitattributes` (LF, `corpus/** -text`, бинарники помечены), `rustfmt newline_style = "Unix"`; EOL-only коммит: `diff -w --ignore-cr-at-eol` = только эти два файла; рабочая копия перечитана в LF |
| `3ecc210` | `cargo fmt` — 15 файлов; по модулю пробелов/переводов строк отличия только сортировка импортов и trailing-запятые |
| `d17e746` | `vect-project`: два `///` возвращены владельцам (`struct Project`, `fn rename_function`); за этой ошибкой прятались `vect-cli`/`vect-mcp` — они оказались чистыми |
| `50175c6` | `vect-ui`: 40 линтов (`clippy --fix` + руками); `fatal_message_box` под тем же `cfg`, что вызовы; `linear_panes` удалён (мёртв с `7e1a46c`); `#[test]` возвращён; три `too_many_arguments` — allow с пометкой долга |
| `84667aa` | застревание full-Snapshot (`b507de0`): `Msg::Superseded { image_id, rva }` за каждую выброшенную/обогнанную задачу, UI сбрасывает `Loading`/`full_upgrade_pending`; готовые снимки применяются всегда (ключ — rva); `poll_worker` не коалесцирует Snapshot (light не вытеснит full). Тесты: 2 на `JobInbox`, 2 на `App` (сценарий A→B→A) |

## Ворота
- `cargo fmt --all --check` — зелёный (впервые с 17.09).
- `cargo clippy --workspace --all-targets -- -D warnings` — зелёный (впервые с `8a9bb21`).
- `cargo test -p vect-ui` — 163 + 23 (было 159 + 23: +4 новых, +1 возвращённый, −1 константный).
- `cargo test --workspace --no-fail-fast`, baseline `master @ b507de0` (до правок): 144 бинарника,
  **1141 passed / 1 failed / 7 ignored**. Оракул 3 компилировал через `cl` — ни одного skip
  (`*_compiles_and_oracle3_is_zero` ok на x64/x86 Od, включая trap_opaque/flatten/vm/overlap);
  `high_gate` 938 с; `oracle3_skip_3_is_named_not_silent` ok.
- Единственный FAILED — `vect-image/tests/pdata_test.rs::a_table_that_runs_past_the_end_of_the_image_stops_rather_than_reading_garbage`.
  **Не из UI-потока и не из этой ветки**: живой `../remu64` (`dbeba49`) сделал rdex строже —
  `PeImage::load` отвергает образ, чья data-directory выходит за `SizeOfImage`
  (`NotAPe("data directory 3 runs from 0x2000 to 0x100001fff, past SizeOfImage 0x4000…")`),
  а тест ждёт, что образ откроется и VectRE сам остановится на краю. Права сторона — rdex;
  тест надо переписать на «образ отвергнут, директория названа». Это территория стадии
  handoff (`vect-image` → rdex-парсеры), здесь не трогаем — по правилу «не расширять scope».
- Прогон ветки `stage-cleanup` (`84667aa`): 144 бинарника, **1145 passed / 1 failed / 7 ignored** —
  тот же единственный `pdata_test`, +4 новых теста (`Superseded`), +1 возвращённый
  (`default_tree_json_roundtrips`), −1 константный (`confirm_constants` → `const _`).
  Решение владельца: merge как есть, `pdata_test` — в стадии handoff.

## Не сделано (сознательно)
- «пул 2–8» (`35fc799`) сериализован на `opened.lock()` — `Snapshot`/`Search` держат mutex на
  всё время salsa-запроса; нужен спек (per-image `Database` или snapshot-клоны salsa).
- `JobInbox.closed` никогда не выставляется; `Worker` без `Drop`.
- Прогресс autoanalyze `1 − left/(left+1)` не зависит от total — полоса врёт.
- `app.rs` 4077 строк.
- `DOREALIZATSIYA.md` P0–P4 — отдельная стадия (P0 xtask gate закрыл бы «тихие skip» навсегда).
- Handoff `../remu64/docs/VECTRE-HANDOFF.md` — следующая стадия сразу после merge:
  `vect-image/minidump.rs` (temp-file + `to_vec` + свой overlap-check → `Arc`-память rdex),
  `exports.rs`/`pdata.rs` → `read_pe_exports`/`read_pe_exception_directory`, и тот самый
  `pdata_test`.
