# Журнал стадии F — MCP-сервер

Спек: `docs/superpowers/specs/2026-09-12-stage-f-mcp-design.md`.
План: `docs/superpowers/plans/2026-09-12-stage-f-mcp.md`.
Ветка: `stage-f`, в основном чекауте. База: 0459b2b.

## Задачи

### Задача 1 — `vect-print`: один принтер для CLI и сервера

Стадия F строит MCP-сервер, чьи инструменты обязаны печатать слово в слово то
же, что печатает `vectre`. Чтобы это не держалось на дисциплине двух копий
текста, печать шести команд вынесена из `vect-cli` в новый крейт `vect-print`;
CLI и сервер теперь зовут один и тот же код.

Что переехало. Тексты команд `functions`, `cfg`, `vir`, `ssa`, `census`,
`ssa-census` перенесены дословно в функции `vect-print`, возвращающие `String`
(через `std::fmt::Write`). CLI в этих командах больше не печатает `println!` —
только `print!("{}", …)` над возвращённой строкой — и оставляет себе свои
`bail!` (они идут в stderr через `anyhow`, к stdout отношения не имеют).
Файл `crates/vect-cli/src/render.rs` удалён: его `render_cfg` стал
`vect_print::cfg`. Тело `ssa` (расшифровка интринсиков и метрики флагов) уже
жило в `vect_db::render_ssa` — `vect-print` его реэкспортирует как `ssa_body`,
а заголовок печатает своей `ssa_header`; строки «ОТКАЗ» перед `bail` вынесены
в `ssa_refusals`. Обход блока в `vir` (декод → лифт → печать пары «инструкция
→ операции») теперь целиком в `vect_print::vir` — в одном месте, а не в CLI.

Публичный интерфейс `vect-print`: `functions`, `cfg`, `vir`, `ssa_header`,
`ssa_refusals`, `census`, `ssa_census` (все возвращают `String`) и
`pub use vect_db::render_ssa as ssa_body`.

Строка времени. `ssa-census` печатает строку `"  время {:.1} с"` последней.
У сервера времени нет: `vect_print::ssa_census(path, bits, c, None)` опускает
ровно эту строку, `Some(elapsed)` — печатает. Маркер строки времени —
подстрока **`время`** (полностью `"  время {:.1} с"`); задача 4 отфильтровывает
именно её при зеркальном сравнении вывода сервера с CLI.

Проверка на побайтовую тождественность. Старый `vectre` (release, коммит
0459b2b, сборка в отдельном `--target-dir` в scratchpad, чтобы не трогать
основной кэш) и новый `vectre` (release) прогнаны на пяти образах
(`notepad.exe` и `kernel32.dll`/`wintrust.dll` из System32, `wintrust.dll` и
`notepad.exe` из SysWOW64) по командам `functions`, `cfg <entry>`,
`vir <entry>`, `ssa <entry>`, `ssa <entry> --raw`, `census`,
`census --intrinsics --top 5`, `ssa-census --states 1` (строка времени
исключена из сравнения). Стандартные выводы совпали побайтово (`cmp`).

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D
warnings`, `cargo test --workspace` — зелёные, без правок ожиданий в тестах
`vectre` (`real_image_test`, `census_test`, `ssa_census_test`,
`ssa_real_image_test`, `not_a_pe_test`). В `real_image_test` тест сравнения
CFG теперь зовёт `vect_print::cfg` вместо `render::render_cfg`, и добавлен
тест, что `ssa_census(..., None)` не содержит строки времени, а
`Some(_)` — содержит.
