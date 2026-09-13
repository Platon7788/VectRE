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

### Задача 3

Есть сервер. `vect-mcp` — крейт с библиотекой и бинарём `vectre-mcp`: MCP
по Streamable HTTP (`rmcp 3.3.0`, `axum 0.8`) на `127.0.0.1`, инструменты —
зеркало запросов `vect-db`, текст — из `vect-print`. Первые четыре
инструмента: `open(path)` → `{image, path, bits, base, entry, sections[]}`,
`close(image)` → `{}`, `images()` → `{images: [{image, path, bits,
patches}]}`, `functions(image)` → `{items: [{addr}], total}` плюс текст,
равный stdout `vectre functions`. Каждый ответ — два блока: `structured_content`
(схема из `schemars` через `schema_for_type::<T>()`) и один текстовый блок;
`both(text, &value)` собирает это из `CallToolResult::structured` с заменой
`content`. Ошибка ядра или аргумента — `invalid_params` с её текстом
(`reading {path}: …`, `parsing {path}: not a usable PE image: …`, `no such
image: img1`, `0x10 is not code`); упавший поток или отменённый запрос —
`internal_error`, сервер живёт дальше.

Правило снимка. Протокол 2026-07-28 сессий не имеет, SDK обслуживает его
без состояния — открытые образы живут в сервере (`Workspace`) и общие для
всех клиентов; на образ одна `Database` в `Arc<Mutex<(Database,
ImageInput)>>`. Чтение — `ImageSlot::with_db(ct, f)`: `spawn_blocking`, в
блокирующем потоке короткий замок → `db.clone()` → отпустить → `f` на снимке
под `vect_db::catch_cancelled`. Снимок живёт только внутри этого замыкания
и никогда не ждёт мьютекса `db`, держа себя, — а мьютекса, если идёт патч,
ждёт блокирующий поток, не исполнитель tokio. Запись — `ImageSlot::patch`
под тем же мьютексом: `zalsa_mut` salsa ждёт, пока чужие снимки отпустят
базу, отменяя их запросы; читатель получает `None` из `catch_cancelled`,
отпускает снимок и повторяет на новой ревизии. `catch_cancelled` — в
`vect-db` (единственное место, знающее `salsa::Cancelled`): тест
`snapshot_test` подтверждает, что патч из главного потока действительно
отменяет `ssa_census` в снимке (в прогоне сработала ветка «отменён»), и
`patch` завершается, не зависнув. Сервер повторяет это в
`workspace_test`: четыре параллельных `ssa_census` плюс патч — патч
завершился, все четверо ответили тем же числом функций.

Счётчик пересчётов — лениво, как решено в брифе: `PatchOutcome { applied }`,
а `patches()` отдаёт `AppliedPatch { addr, old, new, reexecuted_since: {cfg,
vir_ssa} }` — что исполнилось заново *с момента патча до момента вопроса*.
После каждого `with_db` снимок отдаёт `take_executed()` в журнал слота
(буфер общий для всех клонов — `Arc<Mutex<Vec<String>>>` в `Database`, так
что туда попадает и то, что посчитали соседние снимки); в журнал пишется,
только пока есть хоть один патч. На notepad64 после прогрева SSA всех 451
функций, одного патча первого байта точки входа и повторного SSA всех:
`cfg` 34, `vir_ssa` 1 — те же порядки, что в воротах A4.

Что доказали первые ворота. `mirror_test`: на пяти образах текст
`functions` через живой сервер и клиент того же SDK равен `vectre functions
<path>` байт в байт (тот же путь в `open` и в `vectre`; заголовок печатает
его как дан). `tools_test`: четыре инструмента с `outputSchema`, `open` того
же файла — тот же `img1`, `images`, `close`, ошибки — `invalid_params` с
текстом ядра. Токен `Authorization: Bearer` (`axum::middleware::from_fn_with_state`,
сравнение без ранних выходов) и `allowed_origins` проверены руками через
`curl`: без токена и с чужим — 401, чужой `Origin` — 403 от SDK; тесты —
задача 6. `vectre-mcp --listen 0.0.0.0:7391` отвергается при старте.

Отклонения. (1) `CARGO_BIN_EXE_vectre` в тестах `vect-mcp` не существует:
cargo даёт `CARGO_BIN_EXE_*` только для бинарей своего пакета, а
dev-зависимость от `vect-cli` (пакет без библиотеки) молча отбрасывает
(«ignoring invalid dependency … missing a lib target»). Каркас собирает
`vectre` сам — `env!("CARGO") build -p vect-cli --bin vectre` один раз на
процесс, тем же профилем — и берёт его рядом с `vectre-mcp` в каталоге
сборки; вложенный `cargo build` внутри `cargo test --workspace` работает,
замок каталога сборки на время прогона тестов не держится. (2) `both`
возвращает `Result<CallToolResult, McpError>`, не голый `CallToolResult`:
`serde_json::to_value` формально может отказать, и `?` в инструментах
дешевле, чем `expect`. (3) `StreamableHttpServerConfig` — `#[non_exhaustive]`,
строится через `with_json_response`/`with_allowed_origins`, не литералом.
(4) Идентичность образа — по каноническому пути (`fs::canonicalize`), не
по строке: `notepad.exe` и `NOTEPAD.EXE` — одна база и один журнал патчей;
`path` слота остаётся тем, каким его дали первым. (5) Версии из
`cargo add`: `base64 0.23`, `rand 0.10` (те же линии, что у `rmcp`), не
0.22/0.9 из брифа; `rmcp` приколочен `=3.3.0`. (6) `ImageSlot::patch`
синхронен и блокирует до отпускания снимков — задача 5 обязана звать его из
`spawn_blocking`, как делает `workspace_test`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-D warnings`, `cargo test --workspace` — зелёные.

### Задача 4

Все инструменты чтения, текст + структура, пагинация, ресурсы; ворота 1
целиком. К `open`/`close`/`images`/`functions` добавились `sections`,
`entry`, `exports`, `imports`, `bytes`, `find_bytes`, `strings`,
`function`, `disasm`, `callers`, `callees`, `cfg`, `vir`, `ssa`, `census`,
`ssa_census` — двадцать инструментов, у каждого `outputSchema` из
`schemars` и описание. Устройство одно на всех: аргумент → `slot.with_db`
→ запрос `vect-db` → принтер `vect-print` → `both(text, json)`; замыкание
снимка возвращает `Result<(String, T), String>`, где `Err` — отказ образа.
`vir` берёт входной блок `cfg` и зовёт `vect_print::vir` с `PageSource`,
`disassembler(bits)` и `X86Lifter::new(bits)` внутри замыкания — ради
этого у `vect-mcp` появилась зависимость `vect-lift`, как у `vect-cli`.
Счёт `{ops, refused}` в структуре `vir` — из того же обхода, что и
текст: `vect_print::vir_counted` возвращает `VirText { text, ops, refused }`,
а `vir` для CLI — его `.text`; второго пути через `vir_low` у инструмента
нет, и зеркальный тест сверяет счёт со строками текста на пяти образах.
`ssa_census` и `census` — пока обычные инструменты (задача в задаче 5).

Ошибки — двух родов, как у `vectre` два потока. Неверный аргумент (чужой
образ, кривой шаблон, чужой курсор, `len` вне 1..=4096) — ошибка
протокола `invalid_params`. Правильный аргумент, на который образ не
отвечает, — ответ с `isError` и текстом, слово в слово равным тому, что
`vectre` печатает в stderr после `Error: `: `cfg`/`ssa`/`function`/`disasm`
на адресе вне кода — `{addr:#x} is not executable code in {path}`; `vir`
— `не код` (как `context("не код")` в CLI); `ssa` на функции с отказами
лифтера — строки `ssa_refusals` (stdout у CLI) плюс сообщение `bail`;
ошибка построителя — цепочка `anyhow` в формате `{:?}`
(`{addr:#x}: SSA не построена\n\nCaused by:\n    …`), собранная тем же
`anyhow`, чтобы не гадать о формате. Тест `ssa_refusals_mirror_the_cli_stderr`
обходит функции образов, пока не встретит отказ каждого рода, и сверяет с
`stdout + stderr` подкоманды: на этом хосте найден только отказ
построителя (wintrust64 `0x1800022f5`, точка входа внутри цикла);
отказов лифтера в корпусе нет — как обещала A2c.

Курсор: `base64url("{offset}:{version}")`, версия — `patch_count()` слота;
`functions`, `strings`, `find_bytes` листают по 500 без `limit`, курсор с
чужой версией — `invalid_params` «stale cursor». Текст страницы
`functions` — принтер над адресами страницы, поэтому зеркальный тест
просит `limit: 100000`, а не полагается на 500: у kernel32 функций 2602.

Ресурсы: `resources/list` — открытые образы `vectre://{image}`, три шаблона
`vectre://{image}/{function|disasm|ssa}/{addr}` (адрес hex, как у
`vectre`); `read_resource` зовёт те же `read_function`/`read_disasm`/
`read_ssa`, что и инструменты, и отдаёт тот же текст; отказ образа для
ресурса — `invalid_params` с тем же текстом. SDK по протоколу 2026-07-28
отдаёт `resource_not_found` как `invalid_params` (SEP-2164) — тест
проверяет сообщение, не код.

Ворота 1: `cargo test -p vect-mcp` — 25/25 за 55 с. `mirror_test`: пять
образов, `functions`/`cfg`/`vir`/`ssa`(и `--raw`)/`census`(и
`--top 5 --intrinsics`) байт в байт; `ssa_census --states 2` без строки
`время`: notepad64 1.9 с, kernel32 7.7 с, wintrust64 5.0 с, wintrust32
3.8 с, notepad32 1.3 с через MCP (CLI на 0.1 с дольше — запуск процесса);
весь тест 40 с, `states: 1` не понадобился. `tools_test`: 20 инструментов
со схемами, пагинация по 100 собирает ровно `total` без повторов,
`disasm` = `cfg` по блокам, `callers`/`callees` симметричны на 20 функциях,
`bytes` = `Image::bytes_at` (в коде, в заголовке DOS и через конец
`.text`), `strings` содержит `Notepad`, `imports` — `GetProcAddress` (из
API-set на этом хосте), `find_bytes` по первым 4 байтам входа находит
вход, `sections`/`entry`/`exports` = `vect_image::Image`, ресурсы = текст
инструментов. `cargo fmt --check`, `clippy -D warnings` чисто;
`cargo test --workspace --exclude vect-db` 2 м 25 с, `cargo test -p vect-db
--release` 1 м 36 с (оракул 38 с) — по обновлённой политике ворот.

Отклонения. (1) `exports` без `ordinal`: `vect_image::ExportedSymbol` его
не хранит, `{name, addr}`. (2) У `ssa` в структуре нет `error?`: отказ
идёт ответом с `isError` без структуры. (3) `callers`/`callees` — объект
`{addr, items}`, не голый массив: структура MCP обязана быть объектом.
(4) `Census` в JSON — `by_code` только с отказами или интринсиками (то,
что печатают таблицы), не все сотни кодировок. **Правка 1** (решение F1,
фикс-раунд задачи 7): фильтр снят — `by_code` теперь полная таблица, как и
значит «`Census` как JSON»; лишних строк — сотни, ответ всё равно мал.
(5) `is_error` у успешного
ответа — `Some(false)` (так ставит `CallToolResult::structured`), тесты
проверяют `!= Some(true)`.

### Задача 5

Задачи, ход, отмена; `patch`/`patches`; ворота 2–4. Сервер объявляет
расширение `tasks` (`ServerCapabilities::builder().enable_tasks()`), держит
`TaskManager` в `VectServer` (клон на запрос делит его, как `Workspace`) и
переопределяет `call_tool` (макрос `tool_handler` генерирует его только
если метода нет): для клиента, чьи возможности содержат
`io.modelcontextprotocol/tasks` (`context.client_capabilities()
.is_some_and(|c| c.supports_tasks())` — у протокола 2026-07-28 без сессий
возможности клиента приходят в `_meta` каждого запроса), `ssa_census`
всегда, а `census` на образах больше `TASK_THRESHOLD = 1000` функций
возвращают `CallToolResponse::Task(CreateTaskResult::new(task))`; остальное
идёт через `ToolCallContext` в маршрутизатор, как прежде. `get_task`,
`update_task`, `cancel_task` — делегаты `TaskManager`.

Тело задачи (`tasks.rs`) — то же `slot.with_db`, что у инструментов, но
перепись идёт **по функциям**: `ssa_verdict` (или `function_census`)
каждой из `functions`, между функциями `if ct.is_cancelled()`, в конце
`ssa_census`/`census` — свёртка по готовым мемо, мгновенная. Тем же ходом
(`census_walk`/`ssa_census_walk` в `tools`) считают и обычные инструменты
— у них токен запроса теперь тоже проверяется между функциями, как велит
§5. Отмена: `tokio::select!` между `ct.cancelled()` и `with_db`, где `ct`
— свой токен задачи, который гасит мост из `TaskContext::cancelled()`;
задача становится `cancelled` сразу (`TaskExit::Cancelled`), а
блокирующий поток отпускает снимок на ближайшей функции. Ход: замыкание
шлёт `(сделано, всего)` в `mpsc::unbounded_channel` раз в `PROGRESS_EVERY
= 100` функций и в конце; async-сторона пишет `TaskContext::set_status_message
("1200/2602 функций")` и, если запрос нёс `progressToken`
(`ctx.meta.get_progress_token()`), шлёт `peer.notify_progress(
ProgressNotificationParam::new(token, done).with_total(total).with_message(…))`,
ошибку глотая. По завершении задача ждёт репортёра, чтобы «всего/всего»
легло до статуса `completed`; при отмене репортёр обрывается.

Две вещи, которых брифинг не знал. (1) `notify_progress` для клиента без
сессий мёртв: транспорт после JSON-ответа `CreateTaskResult` закрывает
канал, `send` возвращает `TransportClosed`. Ход такому клиенту виден в
`statusMessage` через `tasks/get`; уведомления получит сессионный клиент
(SSE). (2) Токен запроса `RequestContext::ct` в задачу **не** передаётся,
вопреки брифингу: у транспорта без сессий `request_ct.cancel()` зовётся
сразу после терминального JSON-ответа (`tower.rs`, «anything the handler
emits afterwards is undeliverable»), и `ctx.ct` — его потомок; замер
показал отмену через 59 мкс после создания задачи. Задача, привязанная к
нему, умирала бы, не начав. Задачу отменяет только `tasks/cancel`.

`patch(image, addr, hex)`: `parse_hex` принимает `"90 90"` и `"9090"`
(пробелы не в счёт; пустой, нечётный, не-hex — `invalid_params` с текстом
`empty hex` / `hex has an odd number of digits (N)` / `bad hex digit 'z'`);
`slot.patch` — в `spawn_blocking` (он ждёт живые снимки); `PatchError` —
`invalid_params` с текстом ядра (`0x10 is not code`). Ответ `{addr,
applied}`, текст `patched N bytes at 0x…`. Курсоры инвалидируются сами:
их версия — `patch_count()`. `patches(image)` — журнал `{addr, old_hex,
new_hex, reexecuted_since: {cfg, vir_ssa}}` из `ImageSlot::patches()`, с
текстом `  addr  old -> new  reexecuted cfg N, vir_ssa M`. Ответ `patch` —
только `{applied}`: `reexecuted` в момент патча нечего считать (salsa
ленива, пересчёт идёт по мере вопросов), и он живёт на `patches` как
`reexecuted_since` — спек §4 писал `{applied, reexecuted}`, таблица
правится при закрытии.

Ворота (отдельный прогон `--test-threads=1`, debug, 16 ядер):

- **Ворота 2**, `eight_readers_share_one_cache`: два сервера с холодным
  SSA (на одном второму прогону достался бы кэш первого). Восемь функций
  после точки входа kernel32, как велит спек: подряд 55.5 мс, параллельно
  19.7 мс (0.35×) — но это функции по нескольку инструкций, мерится HTTP.
  Поэтому та же проверка и на восьми самых больших по `.pdata`: подряд
  1.079 с, параллельно 0.446 с (0.41×), ответы равны попарно (одна из
  восьми — отказ построителя, тот же на обоих серверах). Оба ≤ 0.75.
- **Ворота 3**, `a_patch_through_mcp_recomputes_one_function`: notepad64,
  `ssa` всех 451 функций восьмёрками, цель — как в `patch_test`
  (последний байт не последней инструкции блока ≥ 4 байт, на отдельной
  базе граф и список функций те же, SSA другая): `0x14000100a` в
  `0x140001008`, `0xdc → 0xdd`. После патча и `ssa` всех снова —
  `reexecuted_since: cfg 34, vir_ssa 1`; число отказов до и после равно;
  `ssa` патченной функции через MCP равен `ssa_header + ssa_body` на базе
  из файла с `vect_db::patch`. Там же: патч по `0x10` → `invalid_params`
  `0x10 is not code`, сервер отвечает дальше.
- **Ворота 4**, `a_cancelled_task_frees_the_server`: `ssa_census` kernel32
  задачей, через 200 мс `tasks/cancel` — статус `cancelled` через 5.3 мс
  (опрос каждые 10 мс); `functions` отвечает; патч сразу после ложится за
  3.5 мс — значит, снимок отменённой задачи уже отпущен.
- Писатель под читателями, `a_patch_during_reads_lands_and_the_readers_answer`:
  восемь `ssa` самых больших функций kernel32 и патч первого байта точки
  входа через 30 мс: патч лёг на 243 мс, читатели закончили на 729 мс
  (повторили чтение на новой ревизии), все восемь ответов равны эталону с
  тихого сервера, в журнале один патч, `images` показывает `1 patches`.
- Задача до конца, `a_finished_task_carries_the_plain_answer_and_the_last_progress`:
  `ssa_census` kernel32 `states: 1` — 8.9 с, `statusMessage` прошёл
  `0 функций`, `100/2602 функций`, … `2500/2602`, `2602/2602 функций`,
  результат задачи (`TaskPayload::Completed { result }` →
  `CallToolResult`) равен ответу второго клиента без `tasks` по тексту и
  структуре. `census` notepad64 (451 функция) клиенту с `tasks` отвечает на
  месте, kernel32 — задачей; чужой образ — `invalid_params` до создания
  задачи; неизвестный `taskId` — ошибка.

`cargo test -p vect-mcp`: 7 unit + 3 concurrency + 6 mirror + 3 tasks +
7 tools + 7 workspace = 33/33. `cargo fmt --check`, `clippy -D warnings`
чисто; `cargo test --workspace --exclude vect-db` и `cargo test -p vect-db
--release` — все `0 failed`.

Отклонения. (1) Токен запроса не связан с задачей (выше). (2) Ход — прежде
всего `statusMessage`, `notify_progress` — по возможности. (3) Ворота 2
измерены на двух серверах и на двух восьмёрках функций. (4) Тест «патч
под читателями» сверяет ответы с эталоном без патча, а не требует
отсутствия `isError`: одна из восьми самых больших функций — отказ
построителя и без патча.

Правка 1 (обзор `64d895c`). `TaskManager` роняет будущее задачи по TTL
или на `shutdown`, и до правки никто не гасил токен обхода: блокирующий
поток шёл до конца со снимком, а репортёр писал ход в задачу, уже
`failed`. Теперь на токене висит `DropGuard` — любая смерть будущего
гасит его; мост и репортёр сами уходят по тому же токену (репортёр —
`select!` с `biased` на отмену, чтобы после конца задачи не легло ни одного
сообщения). `select!` в теле задачи тоже `biased` с отменой первой, а
`ReadError::Cancelled` от `with_db` — `TaskExit::Cancelled`, не `failed`.
TTL настраивается: `VectServer::with_task_ttl_ms`, по умолчанию
`DEFAULT_TTL_MS` (5 мин SDK). Тест
`a_task_dropped_by_its_ttl_stops_its_walk_and_releases_the_snapshot`:
сервер с TTL 10 с (финальная волна: 5 с, см. «Правка 2» ниже и итог), `ssa_census` kernel32 `states: 1`; тест ждёт первого
шага хода, даёт TTL истечь, `tasks/get` — `failed` («TTL elapsed») на
`1600/2602 функций`; через 1.5 с сообщение то же (без стража тест ловил
`800` против `600` и шёл 28 с вместо 15 — обход дожил до конца); патч
после ложится за 1.5 мс. Патч проверяется после сообщения намеренно: он
сам отменил бы снимок через salsa и скрыл бы обход, которого никто не
остановил. Второе: `with_db` пишет
`take_executed()` в журнал внутри блокирующего потока (журнал — `Arc`,
снимок отпущен до замка), а не после `await`, — уроненное будущее теряло
имена, снятые с общего буфера, и `reexecuted_since` недосчитывал. Тест
`a_dropped_read_still_records_what_it_reexecuted`: патч входа notepad64,
`with_db` с `vir_ssa` входа опрашивается ровно один раз через `poll_fn`
(блокирующий поток запущен, ответа ещё нет) и роняется, журнал через
15 мс показывает `cfg 1, vir_ssa 1`; на прежнем коде — `0, 0` навсегда.
Попутно два шума тестов. Клиент SDK по умолчанию собирает `reqwest` с
`pool_max_idle_per_host(0)` — по TCP-соединению на запрос; девятьсот
`ssa` прогрева ворот 3 оставляли девятьсот сокетов в TIME_WAIT, и
повторные прогоны упирались в эфемерные порты Windows (`10048`). Каркас
тестов теперь даёт транспорту свой `reqwest::Client` с пулом
(`StreamableHttpClientTransport::with_client`), прирост TIME_WAIT за
прогон — ноль. И замеры ворот 2–4 в одном бинаре идут по одному (общий
`tokio::sync::Mutex`): друг под другом они шумели на четверть. Порог 0.75
ворот 2 теперь только на восьми самых больших функциях; восемь после
входа (десятки миллисекунд, 0.3–0.76 от прогона к прогону под чужой
сборкой) печатаются, но не судятся.

Правка 2 (финальная рецензия ветки). Тест TTL на тихой машине падал
детерминированно: обход `ssa_census` kernel32 `states: 1` укладывался в
10 с, и задача завершалась раньше, чем истекал TTL. TTL опущен до 5 с;
до истечения тест на каждом опросе требует `Working` и первого прогресса
раньше `ttl − 500 мс`; 3 с не хватило — под чужой нагрузкой первые сто
вердиктов занимают 2.0–2.5 с. Пять прогонов подряд (`--test-threads=1`):
первый прогресс 1.0–2.34 с, обрыв на `300/2602` (раз — `400/2602`),
патч после — 2.0–3.3 мс. Верхняя граница по-прежнему неявная: машина в
1.8 раза быстрее уложит обход в 5 с — тогда TTL придётся пересмотреть.

### Задача 6

Дверь, stdio, `docs/mcp.md`. Дверь была готова с задачи 3 — слой `Bearer`
перед `StreamableHttpService` (схема без учёта регистра, сравнение по всей
длине), `allowed_origins` под порт сервера, `allowed_hosts` SDK по
умолчанию, `--listen` только loopback, токен `--token` или 32 hex-символа
из `rand`, печать в stderr, `--no-token`; задача добавила ей тесты и
зафиксировала коды. `security_test`: без заголовка — `401` с
`WWW-Authenticate: Bearer` (и на `GET`, до `405` транспорта); чужой токен,
`Basic` — `401`; `bearer t` — `200`; клиент SDK со своим `reqwest::Client`
и `Authorization` в `default_headers` — инструменты отвечают; клиент SDK
без заголовка получает от транспорта `AuthRequired { www_authenticate:
"Bearer" }`, не обрыв. `Origin: http://evil.example` и `http://127.0.0.1:1`
(тот же хост, чужой порт) — `403` от SDK; `null`, `http://127.0.0.1:<порт>`,
`http://localhost:<порт>` — `200`. `Host: evil.example` — `403`,
`localhost:7391` — `200` (SDK не смотрит на порт в `Host`). С токеном дверь
раньше SDK: чужой `Origin` без токена — `401`, с токеном — `403`.
`vectre-mcp --listen 0.0.0.0:7391` — выход ≠ 0, stderr «only loopback»,
stdout пуст; `--listen 127.0.0.1:0` печатает адрес и токен ровно из 32
hex-символов. Каркас тестов получил `start_server_with_http` и
`connect_with` — тот же путь, но с чужим `reqwest::Client`.

stdio: `--stdio` (несовместим с `--listen` и `--token`, `--no-token`
терпится — так его зовёт Claude Code) — `server.serve(stdio()).await?
.waiting().await?`; журнал и так шёл в stderr, добавилось только
`with_ansi(stderr().is_terminal())`, чтобы в трубу не текли escape-коды.
`stdio_test`: клиент `TokioChildProcess` на `CARGO_BIN_EXE_vectre-mcp
--stdio --no-token` — `initialize`, 22 инструмента, `open` + `functions`
notepad64 слово в слово как `vectre functions`; и голые трубы с
`RUST_LOG=debug`: каждая строка stdout разбирается как JSON-RPC, `tools/list`
отдаёт 22, закрытие stdin завершает процесс с кодом 0 сам (SDK-клиент
убивает ребёнка при `drop`, поэтому чистый выход по EOF проверяется без
него), stderr непуст.

`docs/mcp.md` (по-русски): что это, запуск и флаги, подключение — Claude
Code (`claude mcp add --transport http … --header "Authorization: Bearer
<token>"` и stdio-вариант), MCP Inspector, Cursor `mcp.json` (оба
транспорта); таблица инструментов; ошибки двух родов; ресурсы; памятка
агенту (open → functions → disasm/cfg → ssa; страницы и курсоры, которые
патч делает `stale`; переписи — задачи для клиента с `tasks`, ход в
`statusMessage`, TTL 5 минут; `patch` — только код, файл не меняется;
числа: восемь `ssa` 0.45 с против 1.08 с, `ssa_census` kernel32 7.7 с
при `states: 2`, память из A4 — 815 МиБ пик при двух полных базах kernel32,
около 400 на базу, notepad64 248); безопасность — что дверь делает и чего
нет: сервер открывает любой файл, доступный его пользователю
(`--allowed-dir` — возможное продолжение, не в этой задаче), все клиенты
делят одно рабочее пространство, изоляции по клиенту нет (протокол без
сессий), токен виден тому, кто видит stderr, в stdio-режиме дверь —
родитель. `docs_test`: раздел `## Инструменты` документа до следующего
`## ` обязан содержать строку `| \`имя\` | первая строка описания |` для
каждого из `list_tools` и ни одной строки `| \`x\` |` про инструмент,
которого нет; при расхождении тест печатает таблицу целиком — её и
вставлять. Второй тест: каждый `uriTemplate` из
`resources/templates/list` и команды подключения упомянуты в документе.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings` чисто; `cargo test -p vect-mcp` — 7 unit + 3 concurrency + 2 docs
+ 6 mirror + 6 security + 2 stdio + 4 tasks + 7 tools + 8 workspace =
45/45. Попутно: `a_task_dropped_by_its_ttl_stops_its_walk_and_releases_the_snapshot`
из задачи 5 трижды упал в этом прогоне с `Completed` вместо `Failed` —
`ssa_census` kernel32 `states: 1` на тихом хосте укладывается в 10 с TTL
(8.9 с в журнале задачи 5), а под чужой `cargo mutants` — нет; те же
бинари на том же коде через минуту прошли трижды. Тест стоит на краю,
код не трогался, отмечено как забота.

### Задача 7

Живой прогон спека §2.5 против настоящих клиентов, правки таблицы спека по
решению F1, раздел итогов в плане. Кода задача не трогала: бинарь — release
с HEAD `2093892`.

Сервер: `target\release\vectre-mcp.exe --listen 127.0.0.1:7391 --token
livetest`, отдельным процессом (pid 20436, stderr в файл). stderr при старте:

```
vectre-mcp: listening on http://127.0.0.1:7391/mcp
vectre-mcp: token livetest
```

**MCP Inspector 2.6.0, режим CLI** (`npx -y @modelcontextprotocol/inspector
--cli`, Node 24.18): флаги `--server-url http://127.0.0.1:7391/mcp
--transport http --header "Authorization: Bearer livetest" --method
tools/call --tool-name … --tool-args-json '{…}' --format json`. Заголовок и
аргументы CLI принимает — `examples/live.rs` не понадобился. Шаги, первая
строка текста ответа и время по стене (в него входит запуск `npx` — см.
ниже):

| шаг | первая строка | стена |
|---|---|---|
| `tools/list` | 22 инструмента, `bytes … vir`, у каждого `outputSchema` | 2.3 с |
| `open path=C:\Windows\System32\notepad.exe` | `img1: C:\Windows\System32\notepad.exe: 64-bit, base 0x140000000, entry 0x1400019b0, 8 sections` | 1.9 с |
| `functions image=img1 limit=5` | `C:\Windows\System32\notepad.exe: 64-bit, base 0x140000000, 5 functions`; структура `total 451`, `next_cursor "NTow"` | 7.5 с |
| `disasm image=img1 addr=5368715696` | `0x1400019b0: 22 blocks`; 119 строк текста | 6.7 с |
| `patch image=img1 addr=5368715699 hex=29` | `patched 1 bytes at 0x1400019b3`; `{addr, applied: 1}` | 2.6 с |
| `disasm` снова | `0x1400019b0: 22 blocks`; одна строка другая: `4883ec28  sub rsp,28h` → `4883ec29  sub rsp,29h`, остальные 118 равны | 1.9 с |
| `patches image=img1` | `C:\Windows\System32\notepad.exe: 1 patches` / `  0x00000001400019b3  28 -> 29  reexecuted cfg 1, vir_ssa 0` | 2.0 с |

Цель патча — по правилу `patch_test`: последний байт инструкции `Flow::Next`
длиной ≥ 2 не в конце блока ≥ 4 байт; взят входной блок
`0x1400019b0..0x1400019c2`, `sub rsp,28h` (`48 83 ec 28`), байт
`0x1400019b3`: `0x28 ^ 1 = 0x29`. `reexecuted cfg 1, vir_ssa 0` — после
патча спрашивали только `disasm` (`cfg` + `listing`), SSA никто не просил;
salsa ленива, счётчик это и показывает.

Время по стене — почти целиком `npx`: `npx -y … --cli --help` без сервера
занимает от 1.7 до 10 с от запуска к запуску (проверка реестра), и 7.5 с у
`functions` против 1.9 с у `open` — тот же шум (тёплый `functions` следом
дал 7.7 с, холодный `disasm` — 1.8 с). Поэтому тот же сценарий прогнан
`curl`-ом без сессий (протокол `2026-07-28`: заголовки `Mcp-Method`,
`Mcp-Name` и `_meta` с `protocolVersion`/`clientInfo`/`clientCapabilities`
обязательны — без них SDK отвечает `-32020` / `invalid_params`), время
`curl -w %{time_total}` — это сервер: `close` 0.11 с, `open` 0.09 с,
`functions` холодный 0.50 с (`vectre functions` из процесса — 0.81 с),
`disasm` холодный 89 мс, тёплый 74 мс, `patch` 70 мс, `disasm` после патча
2.7 мс, `patches` 34 мс. Повторный `open` после `close` даёт новый
идентификатор (`img2`): тот же — только пока образ открыт.

stderr сервера за прогон (138 строк; характерные):

```
INFO rmcp::transport::streamable_http_server::session::local: create new session session_id="b0ba69af-…"
INFO serve_inner: rmcp::service: Service initialized as server peer_info=Some(InitializeRequestParams { … protocol_version: ProtocolVersion("2025-11-25"), capabilities: ClientCapabilities { … extensions: Some({"io.modelcontextprotocol/tasks": {}, "io.modelcontextprotocol/ui": {…}}) … client_info: Implementation { name: "inspector-cli", version: "2.6.0" … } })
INFO serve_inner: rmcp::handler::server: client initialized
INFO salsa::function::execute: functions(Id(0)): executing query
INFO salsa::function::execute: function_bounds(Id(0)): executing query
INFO salsa::function::execute: listing(Id(180)): executing query
INFO salsa::function::execute: cfg(Id(200)): executing query
INFO salsa::runtime: new_revision: R1 -> R2
INFO salsa::function::execute: cfg(Id(200)): executing query
INFO salsa::function::execute: listing(Id(180)): executing query
WARN serve_inner: rmcp::service: response error id=1 error=ErrorData { code: ErrorCode(-32602), message: "no such image: img1", data: None }
INFO serve_inner: rmcp::service: input stream terminated
INFO serve_inner: rmcp::service: serve finished quit_reason=Closed
```

Две вещи, которых тесты не показывали. (1) Inspector CLI 2.6.0 говорит
протоколом `2025-11-25` — SDK заводит ему сессию (`legacy_session_mode`,
риск §9 спека подтверждён живьём): по сессии на каждый вызов CLI, `DELETE`
он не шлёт, 14 сессий за прогон. Сессии не вечны: `SessionConfig::keep_alive`
SDK — 5 минут простоя, первая (23:10:05) умерла ровно в 23:15:05 (`input
stream terminated`). Состояние — образы, патчи — при этом серверное и
общее, как обещал спек. (2) Inspector печатает в stderr `unknown format
"uint64" ignored in schema at path "#/properties/addr"` на каждый
`outputSchema` с `u64`/`u32` — `schemars` пишет `format: uint64`, валидатор
Inspector такого формата не знает и пропускает; на ответы не влияет.
Inspector объявляет `io.modelcontextprotocol/tasks`: `ssa_census` ему ушёл бы
задачей — в сценарий не входило.

**Claude Code.** Временная вторая регистрация, HTTP, дословно:

```
> claude mcp add --scope user --transport http vectre-live http://127.0.0.1:7391/mcp --header "Authorization: Bearer livetest"
Added HTTP MCP server vectre-live with URL: http://127.0.0.1:7391/mcp to user config
Headers: {
  "Authorization": "[REDACTED]"
}
File modified: C:\Users\Platon\.claude.json
> claude mcp list
Checking MCP server health…
…
vectre: D:\GitHub\Rust_Projects\VectRE\target\release\vectre-mcp.exe --stdio - ✓ Connected
vectre-live: http://127.0.0.1:7391/mcp (HTTP) - ✓ Connected
…
> claude mcp remove --scope user vectre-live
Removed MCP server vectre-live from user config
File modified: C:\Users\Platon\.claude.json
```

`claude mcp list` — 2.8 с на всё; в stderr сервера проверка здоровья видна
как два запроса без сессии по `2026-07-28` (`Service initialized … serve
finished quit_reason=Closed`). Постоянная stdio-регистрация пользователя
`vectre` (`vectre-mcp.exe --stdio`) существует и подключена — в этой же
таблице `✓ Connected`; контролёр проверил её из своей сессии Claude Code:
`open` notepad64 → `img1`, `disasm` входа → 22 блока. Интерактивная сессия и
`claude -p` не запускались; регистрация `vectre` не трогалась. По окончании
мой сервер остановлен (`Stop-Process 20436`), из `vectre-mcp` остался
только пользовательский stdio-процесс; stdout сервера за прогон пуст —
журнал идёт в stderr, как обещано.

**Правки спека** (`§4`, `§5`, `§7`) по решению F1 и отклонениям задач 4–5:
`exports` без `ordinal`; `ssa` — `{values, blocks}`, отказ через `isError`,
поля `error` нет; `callers`/`callees` — `{addr, items}`; текст `functions` —
страница; `patch` → `{addr, applied}`, `reexecuted_since` — у `patches`;
`census.by_code` — вся таблица; §5 — ход в `statusMessage`, `notify_progress`
только клиенту с сессией, `ct` запроса в задачу не передаётся, отменяет
`tasks/cancel`; §7 — невозможный аргумент → `invalid_params`, правильный, на
который образ не отвечает, → `isError` с сообщением CLI. В план добавлен
раздел «Что даёт F и чего в нём нет».

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-D warnings`, `cargo test -p vect-mcp --test docs_test --test tools_test` —
зелёные (документы, код не менялся).

## Итог

Стадия F доказала то, что обещал спек §1: агент — любой, не одного вендора —
получает постоянно живущий сервер, чьи инструменты и есть запросы `vect-db`.

Числа. Зеркало: шесть команд `vectre` (`functions`, `cfg`, `vir`, `ssa` и
`--raw`, `census` и `--top 5 --intrinsics`, `ssa_census --states 2`) на
пяти образах — байт в байт через живой сервер, потому что печатает их один
крейт `vect-print`. Один кэш: восемь параллельных `ssa` kernel32 — 0.35×
(функции после входа) и 0.41× (восемь самых больших) от времени подряд при
пороге 0.75. Инкрементальность сквозь MCP: байт в теле функции notepad64
после SSA всех 451 — `cfg` 34, `vir_ssa` 1, те же порядки, что A4. Отмена:
`ssa_census` kernel32 задачей — `cancelled` через 5.3 мс после `tasks/cancel`,
следующий патч ложится за 3.5 мс, снимок отпущен; уроненная по TTL задача
останавливает обход. Патч под восемью читателями ложится (243 мс), читатели
доотвечают на новой ревизии. Живьём: Inspector CLI и Claude Code (HTTP с
`Bearer` и stdio) подключились; `open → functions → disasm → patch → disasm
→ patches` на notepad64 — одна изменённая строка листинга, `reexecuted cfg
1, vir_ssa 0`; на стороне сервера `functions` 0.5 с, `disasm` 89 мс, патч
70 мс. Память — ориентир A4: около 400 МиБ на прогретую базу kernel32,
248 на notepad64, `close` освобождает.

Решения контролёра по ходу стадии (ledger `progress.md`). **F1** (обзор
задачи 4): «deviations 1,2,3,5 from the spec §4 table are justified — spec
table to be amended in Task 7 (exports without ordinal; ssa errors via
isError; callers/callees as {addr, items}; functions text = page).
Deviation 4 (census.by_code filtered): drop the filter — the full tally is
what "Census as JSON" means and it is small — cost if wrong: a few hundred
extra rows per census answer»; «Spec §7 wording ("core error →
invalid_params") to be amended: impossible argument → protocol error;
answerable-but-refused → isError result». Две по безопасности. Задача 3,
`open(path)` читает любой файл, доступный пользователю сервера: «by design
(RE tool opens what the agent names); the boundary is loopback + bearer
token + Origin/Host validation (spec §8). Task 6 must state this in
docs/mcp.md; optional `--allowed-dir` allowlist recorded as a follow-up —
cost if wrong: a leaked token exposes readable files on the user's own
machine». Задача 5, `get_task`/`cancel_task` не привязаны к создателю: «by
design — one trust domain (one token = one user), workspace/images/patches
are shared by all clients likewise, protocol 2026-07-28 has no sessions to
bind to, task ids are SDK-random. Multi-principal isolation is out of F's
scope; recorded as a follow-up alongside `--allowed-dir` — cost if wrong: a
second client with the token could cancel another's census».

Отклонения от спека, все в нём теперь записаны: `exports` без ординала
(`ExportedSymbol` его не хранит); `ssa` без поля `error` — отказ через
`isError`; `callers`/`callees` — объект `{addr, items}`; текст `functions` —
страница; `patch` → `{addr, applied}`, `reexecuted_since` — у `patches`
(salsa ленива, в момент патча считать нечего); `census.by_code` — вся
таблица; `notify_progress` мёртв для клиента без сессии — ход в
`statusMessage`; `ct` запроса в задачу не передаётся (транспорт без сессий
гасит его сразу после ответа) — отменяет только `tasks/cancel`; `is_error`
успешного ответа — `Some(false)`; `CARGO_BIN_EXE_vectre` в тестах `vect-mcp`
нет — каркас собирает `vectre` сам.

Что остаётся дальше. Аннотации и переименования — D (те же инструменты над
теми же запросами); `emulate` — H; подписки на ресурсы — E; `--allowed-dir`
и изоляция по клиенту — если появится второй домен доверия; общий обходчик
инструкций `for_each_instruction` — обходчиков теперь три
(`direct_call_targets`, `vect_print::vir_counted`, `listing`); тест TTL
задачи 5 стоял на краю (обход 9–11 с против TTL 10 с, флакует под нагрузкой) —
финальная волна опустила TTL до 5 с со стражем `Working` до истечения, 5/5 прогонов; остатки SDK — окно записи `status_message`
после смерти будущего задачи и проверка `Host` без порта; сессии
legacy-клиентов живут до `keep_alive` SDK (5 минут).

## Ledger контролёра (SDD)

Перенесён из `.superpowers/sdd/2026-09-12-stage-f-mcp/progress.md` при закрытии стадии; рабочее пространство удалено.

```
# SDD ledger — plan: docs/superpowers/plans/2026-09-12-stage-f-mcp.md
Spec: docs/superpowers/specs/2026-09-12-stage-f-mcp-design.md. Branch stage-f (in place), base 0459b2b (plan commit; master merge-base 2e59ec2).

## Preflight scan
| Pair / task | Produces vs consumes | Found |
|---|---|---|
| T1 → T2 | `vect_print::vir(path, bits, block, src, dis, lifter)` used in listing_test | signature consistent |
| T1 → T3/T4 | `vect_print::{functions, cfg, ssa_header, ssa_refusals, ssa_body, census, ssa_census(…, Option<Duration>)}` | consistent; `ssa_census` time line filtering: T4 filters lines containing the marker from vect_print — T1 must name the marker in its report |
| T2 → T4 | `listing/direct_calls/call_graph/imports/strings/find_bytes`, `Pattern` | consistent |
| T3 → T4/T5 | `ImageSlot::with_db(ct, f)`, `patch`, `patches`, `patch_count`, `both(text, json)` | T3 step 4 revises `PatchOutcome` to lazy `reexecuted_since` — T5 text still says `patch -> {applied}`, `patches -> reexecuted_since`: consistent after the revision |
| T3 internal | tests need `CARGO_BIN_EXE_vectre` → vect-cli as dev-dep of vect-mcp | ok (bin name `vectre`) |
| T3 internal | `HttpConfig.token` handled in T3 (middleware) though tests in T6 | ok |
| T5 internal | tasks compute per-function `ssa_verdict` then `ssa_census` fold for cancellation points | consistent with R5 shape in vect-db |
| T4 spec §2.1 | `ssa_census` gate with `states: 2` (plan) vs spec "ssa_census" — spec does not fix states for the mirror gate | ok |
| Global | "salsa visible only in vect-db" vs `catch_cancelled` wrapping `salsa::Cancelled` in vect-db | ok |
Ruling P1: none needed — scan clean.
Task 1: BASE 0459b2b; implementer sonnet (a8fbfe0ed6f253aed) dispatched.
Task 1: DONE fc5716b (40/40 cmp files identical; time marker 'время'); review dispatched (sonnet).
Task 1 review (sonnet): Approved. Minor (deferred): vect_print::vir carries the decode→lift→print walk (by design, one place for CLI and server; note for final review — with Task 2's `listing` this is the second walker besides direct_call_targets; A4 follow-up `for_each_instruction` stands).
Task 1: complete (commits 0459b2b..fc5716b, review clean)
Task 2: BASE fc5716b; implementer opus (multi-crate: vect-image imports over rdex, four salsa queries, find_bytes over pages).
Task 2: DONE_WITH_CONCERNS f4afa83 (concerns are observations: notepad imports GetProcAddress from api-ms-win-core-libraryloader — Task 4 must not hard-code KERNEL32; listing blocks address-sorted). Review dispatched (opus).
Task 2 review (opus): Approved. Minors (deferred): find_bytes sort guarantee only for ordered section tables (add sort); strings silently skips a section past the image (clamp or comment); calls_test `names == ["call_graph"]` fragility comment; test names `..._from_kernel32` → `..._get_proc_address`; ASCII-then-UTF16 adjacency artefact (spec-compliant).
Task 2: complete (commits fc5716b..f4afa83, review clean)
Task 3: BASE f4afa83; implementer opus (rmcp integration, concurrency design).
Security note (automated review on Task 3 WIP): `open(path)` reads any file the server user can read. Ruling: by design (RE tool opens what the agent names); the boundary is loopback + bearer token + Origin/Host validation (spec §8). Task 6 must state this in docs/mcp.md; optional `--allowed-dir` allowlist recorded as a follow-up — cost if wrong: a leaked token exposes readable files on the user's own machine.
Task 3: DONE_WITH_CONCERNS c3407a9 (harness builds vectre via cargo; ImageSlot::patch sync — Task 5 must spawn_blocking; reexecuted_since counts all readers — gate 3 warms first). Review dispatched (opus).
Task 3 review (opus): Needs fixes. Critical: ABBA lock order between record_executed (patches→executed) and patch/patches (executed→patches) — latent deadlock. Minors to fold into the same round: unbounded retry loop in with_db (cap + error); AppliedPatch doc sentence; open() parse on tokio worker → spawn_blocking; Bearer case; base64 comment. Deferred minor: harness profile/target-dir heuristic.
Fix round 1 (resume implementer ac87b9b265174d451, opus).
Task 3: fix round 1/5 (6 addressed, 0 open; commits c3407a9..0b4a008). Deferred minors: MAX_ATTEMPTS=8 not individually justified; hammer test does not assert a starvation rate; harness profile/target-dir heuristic.
Task 3: complete (commits f4afa83..0b4a008, review clean after round 1)
Task 4: BASE 0b4a008; implementer opus (18 tools, resources, pagination; mirror gate).
Policy (2026-09-12, after Task 3 took 46 min): implementers run `cargo test --workspace --exclude vect-db` (debug) + `cargo test -p vect-db --release`; the full debug workspace suite runs once, by the controller, before the merge.
Task 4: DONE_WITH_CONCERNS 5f4a292 (spec-table deviations: exports no ordinal, ssa no error field, callers/callees wrapped in object, functions mirror uses limit 100000). Review dispatched (opus).
Task 4 review (opus): Needs fixes. Important: limit:0 cursor loop; vir JSON counts untested vs text (second lift path); instructions literal corrupted (17-space runs). Minors: ssa_refusals mirror vacuous if none found; bytes tail crossing image end; census.by_code filter (record); functions page header note.
Ruling F1: deviations 1,2,3,5 from the spec §4 table are justified — spec table to be amended in Task 7 (exports without ordinal; ssa errors via isError; callers/callees as {addr, items}; functions text = page). Deviation 4 (census.by_code filtered): drop the filter — the full tally is what "Census as JSON" means and it is small — cost if wrong: a few hundred extra rows per census answer. Spec §7 wording ("core error → invalid_params") to be amended: impossible argument → protocol error; answerable-but-refused → isError result.
Fix round 1 (resume implementer a5e1dcc5db4bc7c32, opus): Important 1–3 + Minors 1–3 (by_code filter dropped).
Task 4: fix round 1/5 (6 addressed, 0 open; commits 5f4a292..2c14e81). Deferred minor: functions page header count vs total (spec note, Task 7).
Task 4: complete (commits 0b4a008..2c14e81, review clean after round 1)
Task 5: BASE 2c14e81; implementer opus (tasks/cancellation/concurrency gates).
Security note (automated review on Task 5 WIP): get_task/cancel_task not scoped to the creator. Ruling: by design — one trust domain (one token = one user), workspace/images/patches are shared by all clients likewise, protocol 2026-07-28 has no sessions to bind to, task ids are SDK-random. Multi-principal isolation is out of F's scope; recorded as a follow-up alongside `--allowed-dir` — cost if wrong: a second client with the token could cancel another's census.
Task 5: DONE_WITH_CONCERNS 64d895c (gate 2: 0.35×/0.41×; gate 3: cfg 34 / vir_ssa 1; gate 4: cancelled in 5.3 ms; request ct not chained into tasks — stateless transport cancels it right after the CreateTaskResult; progress via statusMessage). Review dispatched (opus).
Task 5 review (opus): Approved, but one Important — aborted task future (TTL/shutdown) leaves the walk running with no cancel signal (missing DropGuard on the task token). Minors: unbiased select can settle a cancel as failed; ledger loses executed names on cancel; progress-restart doc; patch result shape (spec {applied, reexecuted} vs brief {applied}) not in journal; status format. Deviations 1–5 verified in SDK sources and accepted.
Fix round 1 (resume implementer a35b92c5d83cb493a, opus): Important 1 + Minors 2, 3, 4, 6.
Task 5: fix round 1/5 (5 addressed, 0 open; commits 64d895c..6e23e1e). Deferred minors: SDK residual status_message write window (unfixable here); TTL test headroom guard (task still Working before the post-TTL get); journal line about the dropped-read test ("через 1 нс") stale; pre-patch names can be attributed to a patch (narrowed).
Task 5: complete (commits 2c14e81..6e23e1e, review clean after round 1)
Task 6: BASE 6e23e1e; implementer opus (security tests, stdio adapter, docs/mcp.md + docs_test).
Task 6: DONE_WITH_CONCERNS 2093892 (401/403 statuses pinned; stdio test; docs_test regenerates the table). Concern: Task 5's TTL test is timing-fragile (walk ≈9–11 s vs 10 s TTL) — flaked 3× under cargo-mutants load; carry into the final wave (raise TTL headroom / guard). Review dispatched (sonnet).
Task 6 review (sonnet): Approved. Minors (deferred): loopback test infers "nothing bound" from code order (could TcpStream::connect); doc could mention shell history for --token.
Task 6: complete (commits 6e23e1e..2093892, review clean)
Task 7: BASE 2093892; implementer opus (closing: live run, plan section, journal, spec table amendments per F1).
Task 7: first dispatch died with the previous Claude session (nothing persisted); re-dispatched opus (ac7a28bcae91f06a3). Controller verified the user's permanent stdio registration 'vectre' live: open notepad64 → img1, disasm(entry) → 22 blocks.
Task 7: DONE b1b84af (live run via Inspector CLI 2.6.0: open→functions→disasm→patch→disasm→patches, one line changed; claude mcp add/list ✓ Connected/remove). Review dispatched (sonnet).
Task 7 review (sonnet): Needs fixes — two doc-truth items: journal `## Итог` quotes ruling F1 with the "cost if wrong" clause elided inside guillemets; plan section states "16 МиБ рабочего набора" for a live notepad64 server with no measurement in the journal. Ruling: fold both into the final fix wave (docs-only; no dependent work) rather than a separate round — cost if wrong: none.
Task 7: complete pending final wave (commits 2093892..b1b84af).
Final whole-branch review dispatched (opus), base 2e59ec2 (master), head b1b84af.
Final review (opus): With fixes. Important: (1) TTL test red on an idle host (walk finishes inside 10 s) — fix via 3 s TTL + Working guard; (2) gate 3 lower bound vacuous at zero; (3) unused public ImageSlot::snapshot footgun; (4) open() accepts UNC/device paths (SMB hash leak / blocked blocking thread) — reject `\?\UNC\`, `\.\`, require is_file. Minors 5–15 as listed in the review; deferred-minor triage accepted.
Ruling F2: the fix wave takes Important 1–4, Minors 5, 6, 7, 8, 9, 10, 11, 12, 13, 15 and Task 2's find_bytes sort; NOT taken now (follow-ups recorded in the plan): tools/mod.rs split by family, for_each_instruction walker, harness profile heuristic (Minor 14), strings clamp, calls_test fragility, test renames — cost if wrong: a larger single file lives one more stage.
Fix wave dispatched (one implementer, opus).
Final fix wave: commit 30c8f88 (TTL 5 s not 3 — first progress takes 2–2.5 s under load; version read inside with_db closure; memory numbers from a debug server). Re-review dispatched (opus).
Re-review of the fix wave (opus): 15/16 fixed; item 1's doc half missing (plan TTL row, journal Task 5/Итог lines still said 10 s) — done by the controller in the closing commit (docs + two doc comments only). Ruling F3: residual minors parked — `CON:`-style trailing-colon device spellings (metadata fails fast, no hang); a local junction to a share is followed by canonicalize before the second check (doc clause); `open` description says ≈400 MiB (A4 release) while the plan's debug measurement says 281 MiB — both labeled by source; the `Stop` comments claimed the request token is decoupled from shutdown — reworded to "second belt". Cost if wrong: none of these changes a result.
Controller gate: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (debug): 77 suites, 502 tests, 0 failed (22 min under another session's load).
```
