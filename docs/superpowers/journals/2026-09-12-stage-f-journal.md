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

### Задача 2

База умеет отвечать на то, о чём спрашивает сервер, и чего у неё не было:
листинг, кто кого зовёт, импорты, строки и поиск байт.

Что добавлено. В `vect-image` — `Import { dll, name: Option<String>,
ordinal: Option<u16>, iat_addr }` и `Image::imports()` над
`rdex::pe_imports::read_pe_imports` (`iat_addr = base + iat_rva`, по
возрастанию; образ без директории импорта или с нечитаемой — пустой список,
не ошибка). В `vect-analysis` `direct_call_targets` стал `pub` с
доккомментарием, логика не тронута. В `vect-db` четыре модуля:
`listing_query` (`Insn`, `ListingBlock`, `Listing`, запрос `listing` по
функции — обход блока тот же, что у `vect_print::vir`, блоки по возрастанию
`start`), `calls_query` (`direct_calls` по функции — отсортировано, без
дублей; `CallGraph { callees, callers }` и `call_graph` — свёртка по
`functions`, как `census`), `image_query` (`imports`, `strings`,
`FoundString`, `StringKind`, `MIN_LEN = 4` — оба запроса по образу, читают
только `ImageInput.parsed` и патчей не замечают; строки — по всем секциям,
ASCII и UTF-16LE одним проходом на секцию) и `find` (`Pattern: FromStr`,
`PatternError::{Empty, BadToken, TooLong}`, `find_bytes` — не запрос, идёт
страницами базы через `page.bytes(db)`, совпадение засчитывается странице,
владеющей его первым байтом, хвост — из нахлёста; шаблон не длиннее
`HALO + 1 = 16`).

Числа. Рёбер графа прямых вызовов: kernel32 — 3442 (2602 функций, 1196 с
вызовами); notepad64 — 1000, wintrust64 — 2789, wintrust32 — 1954,
notepad32 — 532. Строк notepad64 — 3595 (ASCII 3445, UTF-16 150);
kernel32 — 13716. Отфильтрованных целей вызовов — целей `direct_calls`,
которых нет в `functions`, — **0 на всех пяти образах**: у
`discover_functions` те же цели и та же проверка `is_executable`, а
неисполняемой цели прямого `call` в этих образах не встречается. Фильтр
остаётся правилом на случай, когда встретится. Инкрементальность: после
патча (первый из плана оракула, notepad64) `direct_calls` исполнился заново
у 73 функций из 451 — ровно у тех, у кого пересчитался `cfg`, — и
`call_graph` один раз.

Отклонения от брифа. (1) На этом хосте (Windows 11) notepad — и 64-, и
32-битный — импортирует `GetProcAddress` не из `KERNEL32.dll`, а из
API-набора `api-ms-win-core-libraryloader-l1-2-0.dll`; тесты принимают и
тот, и другой DLL (без учёта регистра), смысл проверки — сам импорт.
(2) Тест листинга в брифе сравнивает `l.blocks[0]` с входным блоком CFG, но
блоки листинга по адресу, а у точки входа notepad64 есть блок ниже её
самой (0x140002fb0 при входе 0x140003130); тест сравнивает блок листинга
со `start == entry`. (3) `Pattern` получил `MAX_LEN`, `len`, `is_empty`,
`as_slice` — тестам нужно смотреть внутрь, а поле приватное; в
`PatternError` кроме `TooLong` — `Empty` и `BadToken(String)`.
`vect-print` как dev-зависимость `vect-db` собралась без цикла.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-D warnings`, `cargo test --workspace` — зелёные.
