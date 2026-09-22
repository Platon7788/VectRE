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

### D2 — кадр: `line` без лишних клонов, `frame_ms` уже есть

Аудит горячего пути листинга подтвердил, что после L1a контракт уже даёт
borrow, а не Vec:

- `ListingDoc::line(index) -> Option<Cow<'_, Line>>` — готовые чанки идут как
  `Cow::Borrowed`, pending-заглушки как `Cow::Owned`.
- `Line { bytes: SmallVec<[u8;16]>, operands: SmallVec<[Token;12]> }` —
  inline-ёмкости покрывают типовую инструкцию, `Line::clear()` держит
  ёмкость между кадрами.
- `line_build.rs` пишет токены прямо через `LineBuilder` в те же `SmallVec`;
  `Vec::new`/`vec!` на горячем пути нет (устаревшее имя `tokens_for_insn`
  из плана — не существует).

Микроправка: `ListingSource::build_line` заменил `clone_from(&line)` на
разделение по `Cow` — `Borrowed` продолжает клонировать (обязательно), а
`Owned` теперь **move**, экономя клон SmolStr'ов в токенах pending-заглушки.
Влияние по перфу невелико (заглушек в кадре единицы), но контракт стал
честным: не платим за клон там, где владели.

`frame_ms` probe: уже полностью покрыт `Diagnostics` HUD
(`crates/vect-ui/src/diag.rs`). F12 включает overlay: 240 сэмплов
(`FRAME_HISTORY`), скользящий график `dt_ms`, среднее и максимум за окно,
per-phase (`ui_ms`/`tess_ms`/`gpu_ms`), гистограмма распределения с
разбивкой по 60fps бюджету (16.7 ms) и хитч-порогу (33.4 ms). `event_loop`
зовёт `diag.tick()` на каждый кадр (`crates/vect-ui/src/event_loop.rs:444`).

Ссылки:
- `ListingSource::build_line` — `crates/vect-ui/src/listing_source.rs:74`.
- `Diagnostics` — `crates/vect-ui/src/diag.rs:125`.
- Хоткей F12 — `crates/vect-ui/src/event_loop.rs:293`.

### D3 — листинг живёт во время discovery

Проблема до D3: `Job::LoadFunctions` открывал слот и **сразу** гнал
`functions_of` (минуты на `r_clmods.dll`, 28k функций, VMProtect). Слот
попадал в `opened` только после финального `Msg::Functions`. Всё это время
`ListingChunk` возвращал `image is not loaded`, документ показывал
`computing` на каждом чанке. Пользователь видел пустоту, пока discovery
считалась.

Что сделано:
- `Opened { functions_final: Arc<AtomicBool> }` — все клоны слота делят
  один флаг: карта воркера, pending-jobы, снапшоты. Discovery поднимает
  его один раз, после `functions_of` (в кэш-пути — сразу).
- Новый `Msg::Opened { image_id, bits, base, entry }` — шлётся сразу после
  `open_slot`, до запуска discovery. UI по нему включает `slot_open` и
  разрешает `request_chunks`. Флажок `analysis_unlocked` остаётся: без
  подтверждения пользователя чанки не идут.
- `load_functions` разбит: коллбек `on_slot_open(&slot, base, entry)`
  вставляет клон в карту воркера и шлёт `Msg::Opened` **до** `functions_of`.
  После discovery: `functions_final.store(true)`, шлётся `Msg::Functions`.
- `build_chunk` ветвится по флагу: линейная развёртка (`build_chunk_linear`)
  не зовёт `functions_of` (он бы блокировался в salsa на весь discovery в
  другом воркере — критично после D1) и не рисует заголовков функций, кроме
  entry-баннера. После `Msg::Functions` документ очищается
  (`doc.clear_chunks() + doc_requested.retain(!=id)`) и следующий кадр
  перезапрашивает видимые чанки полным путём с заголовками.
- `ViewState::slot_open: HashSet<u64>` (+`is_slot_open`/`mark_slot_open`/
  `mark_slot_closed`) — заменяет `functions_final` в гейте `request_chunks`.
  `remove_image_tab` чистит и его.
- `recv_timeout` в тестах теперь пропускает `Msg::Opened`, как раньше
  пропускал `Msg::Progress`/`Msg::FunctionsPartial` — для тестов финальный
  ответ важен.

Тест `build_chunk_before_discovery_shows_bytes_without_function_headers`
подтверждает контракт: свежий `open_slot` → `build_chunk` даёт ≥ 1 строку,
не более одного `FunctionHeader` (только entry), и `db.take_executed()` не
содержит `functions(...)`. После `functions_final.store(true)` тот же чанк
собирается с заголовками из `functions_of`.

Ссылки:
- `Opened.functions_final` — `crates/vect-ui/src/worker.rs`.
- `Msg::Opened` — там же (перечень `Msg`).
- `build_chunk_linear` — там же.
- `ViewState::slot_open` — `crates/vect-ui/src/view.rs`.
- `App::request_chunks` gate — `crates/vect-ui/src/app.rs`.

Ручной замер (UI) — при следующем открытии `r_clmods.dll`: листинг должен
появиться через ~1 с после открытия (парсинг PE), заголовки функций
дорисоваться после «Функции [N/N]». До D3 — ничего до финала (минуты
пустоты).

## Часть B — B2 (2026-09-22): шапка функции в листинге

Проблема: каждая функция листинга представлялась одной строкой
`name proc near` — IDA-подобная семантика (сигнатура, соглашение, сохранённые
регистры, CODE XREF) не показывалась. Аналитик читал листинг «в
слепую», без входного контракта.

Что сделано:
- `line_build::header_meta(addr, segment, text) -> Line` — новая обёртка над
  `LineKind::Comment` со сохранением адреса и сегмента (клик по строке
  ведёт на начало функции).
- `worker::function_header_lines(slot, addr, name, segment, is_entry, funcs,
  names, graph) -> Vec<Line>` собирает блок над `FunctionHeader`:
  1. `Comment` с сигнатурой: `ret conv name(params)   ; confidence
     [· noreturn]`. Тип возврата / параметров — `int8_t/int16_t/int32_t/
     int64_t/float/double` по `ValueKind + size`. Имя параметра —
     регистр из `Abi` для `ParamLoc::Reg`, `arg_XX` для `Stack`.
  2. `Comment` с preserved / frame / returns / tails:
     `preserved: rbx rbp · frame: balanced · returns: 3 · tails: 0`.
     `frame_word` — `balanced` при `Partial::done`, иначе `not balanced`.
  3. Ноль или до 8 `Comment`-строк CODE XREF по `CallGraph::callers`:
     `CODE XREF: main+2Ah ↑p` (стрелка по знаку `caller ⋛ addr`).
  4. Существующая строка `FunctionHeader` — `name proc near`.
- `build_chunk` встраивает блок в место, где раньше был одинокий
  `line_build::function_header`. Всё считается через salsa
  (`signature`/`frame`/`abi_of`/`call_graph`) — memoized; первый вызов
  для функции стоит анализа, дальше — lookup.

Инвалидация. Salsa делает точную инвалидацию сама: `signature`/`frame`
пересчитываются только когда меняются входы (байты образа); rename и
overlay-правки идут через `doc.clear_chunks()` (уже есть) — следующий
`build_chunk` возьмёт свежее имя. Никакого нового кэша в ViewState,
никакого нового поля в `Job::ListingChunk`, никаких новых Line-вариантов
в egui-listing — то, что план 2026-09-18 предлагал добавить, оказалось
избыточным после L1a/L1b.

Дизайнерский выбор. B2 (полный) вместо B2-mini/medium: разделение
«chunk = байты + декод» и «header = семантика функции» — правильная
граница. Считать header в snapshot-джобе (как предлагал план через
`ViewState::header_blocks`) было бы честно, но требует новых типов, кэша
по `snapshots_version`, `clear_chunks_in`, ре-запросов на `Msg::Snapshot`.
Salsa memoization уже делает то, ради чего этот плумбинг существовал —
атомарная инвалидация по адресу. Меньше кода — то же поведение.

Тест `function_header_block_shows_signature_preserved_and_code_xrefs`
(на `calls-x64-Od.exe`, `busy` вызывается из `main`) проверяет:
- есть сигнатурная строка с `win64` + `busy(` перед `FunctionHeader`;
- есть строка с `preserved:` + `frame:`;
- есть `CODE XREF:` с `main+`.

Плюс правка в `a_known_function_chunk_has_a_header_symbol_refs_labels_and_block_starts`:
`body_end` теперь останавливается и на `Comment` с чужим адресом —
header-блок следующей функции больше не считается телом текущей. Сам
тест продолжает падать на пред-существующей проблеме `label_ref
0x140028807` (не связана с B2 — фейл был до D-серии).

Ссылки:
- `line_build::header_meta` — `crates/vect-ui/src/line_build.rs`.
- `function_header_lines` — `crates/vect-ui/src/worker.rs`.
- `enclosing_function` — там же.
- `Cargo.toml` — добавили `vect-decomp` для типов `Signature`/`Frame`/
  `Abi`/`ParamLoc`/`ValueKind`/`Confidence`/`Convention`.

## Часть B — B4 (2026-09-22): данные по типу в листинге

Проблема: `.rdata`/`.data.rel.ro`/`.pdata` печатались одинаково — 16 байт
hex через строку. Строки, таблицы указателей vtable, записи `.pdata`
выглядели как безымянный шум; аналитик читал `db AA, BB, CC …` вместо
`aHello db 'Hello',0` или `dq offset parse_header`.

Что сделано:
- `line_build::string_row(addr, name, is_utf16, text, bytes, segment) -> Line` —
  `aName db 'text',0` (ASCII) или `aName dw 'text',0` (UTF-16). Байты —
  сырые (включая терминатор). Экранирование `'` и `\` внутри литерала.
- `line_build::pointer_row(addr, width, target_addr, target_name, segment,
  bytes) -> Line` — `dq offset name` (64-бит) / `dd offset name` (32).
  `symbol_ref` цели даёт навигацию кликом.
- `line_build::runtime_function_row(addr, begin, begin_name, end, unwind,
  segment, bytes) -> Line` — одна строка-структура
  `RUNTIME_FUNCTION <begin, begin+lenh, unwind_XXXX>`. Три symbol_ref для
  трёх полей. UNWIND_INFO не декодируем — задача крупная (версии, codes,
  chaining), в бэклоге.
- `build_chunk` в data-ветке (`!executable`) ветвится по правилам:
  1. Если `at` матчит `FoundString::addr` → `string_row`, `at += strlen`.
  2. Иначе если `at % ptr == 0` и слот указывает на функцию / строку /
     секцию → `pointer_row`, `at += ptr`.
  3. Иначе если секция `.pdata` и `(at - sec.start) % 12 == 0` →
     `runtime_function_row`, `at += 12`.
  4. Иначе — 16 байт hex (как раньше).

Индекс строк собираем один раз на чанк: `strings_of(&db, img)` — salsa,
`partition_point` даёт срез внутри чанка + полный индекс для указателей.

Дизайн: без новых Line-вариантов в egui-listing — `LineKind::Data` с
разной мнемоникой (`db`/`dw`/`dq`/`dd`/`RUNTIME_FUNCTION`) и токенами
покрывает всё. Тот же принцип, что B2: расширение семантики без нового
плумбинга. IDA сама использует один тип строки для всех данных.

Тест `rdata_chunk_shows_typed_strings_and_pointers` на `strings-x64-Od.exe`:
находит строку в неисполняемой секции, строит её чанк, проверяет что
хотя бы одна строка данных — `aName db '…',0` с квотированным
immediate-токеном.

Правка `a_text_chunk_covers_every_byte_exactly_once…`: тест раньше
требовал `mnemonic == "db"` для каждой data-строки. Теперь допускает
`db|dw|dq|dd|RUNTIME_FUNCTION` — новые типизированные представления.
`line_bytes` по-прежнему считает от `l.bytes.len()` — покрытие каждого
байта секции ровно одной строкой сохранено.

Backlog:
- UNWIND_INFO decoding (version/flags/codes; chained → перекрёстная
  ссылка на родительский RUNTIME_FUNCTION).
- Struct-типы через `vect-types` для `.data`/`.bss` глобалов, когда
  анализ типов даст структуру.

Ссылки:
- `line_build::{string_row, pointer_row, runtime_function_row}` —
  `crates/vect-ui/src/line_build.rs`.
- Data-ветка `build_chunk` — `crates/vect-ui/src/worker.rs`.

## Часть B — B5 (2026-09-22): баннер документа

Проблема: листинг открывался прямо с первой инструкции — ни имени файла,
ни хеша, ни разрядности, ни списка секций. Аналитик не мог по одному
взгляду понять, какой образ он читает.

Что сделано:
- `Opened { digest: Arc<OnceLock<String>> }` — SHA-256 файла считается один
  раз при первой сборке баннера, все клоны слота делят результат. Повторный
  build_chunk первого чанка (rename → `doc.clear_chunks()`) не пересчитывает.
- `worker::banner_lines(slot) -> Vec<Line>` — блок `LineKind::Comment` строк
  с адресом первой секции: `File Name`, `SHA256`, `Format`, `Imagebase`,
  `Entry point`, `Sections : N` + per-section (`  .text 401000h-405000h code`
  до 16 строк, дальше «…N more»), `PDB : loaded|not found`, `Diagnostics`
  (`(none)` или число + до 8 записей).
- `build_chunk` и `build_chunk_linear` (D3) на первом чанке первой секции
  прибавляют баннер. Работает и до discovery — читается из parsed-образа,
  не из salsa-запросов.

Дизайн: без нового `Line::Banner` варианта — тот же принцип, что B2/B4.
`LineKind::Comment` с адресом секции достаточно; клик по любой строке
баннера ведёт на начало кода. План 2026-09-18 сам пивотится с `Banner`
на «только Comment-строки» в тексте — тут это выполнено.

Backlog: копирование хеша в клипборд по хоткею, кликабельный путь файла
(открыть в проводнике), decoded timestamps (Coff timestamp header — сейчас
не показывается).

Тест `the_first_chunk_opens_with_the_document_banner` на `calls-x64-Od.exe`:
все шесть якорных строк (`File Name`/`SHA256`/`Portable executable for
AMD64`/`Imagebase`/`Entry point`/`Sections`) + `.text` в списке секций
должны быть в комментариях первого чанка с адресом начала секции.

Правка `a_text_chunk_covers_every_byte_exactly_once…`: раньше проверялось
`lines[0].kind == Separator`. Теперь ищет позицию Separator и проверяет
секционный баннер за ним — B5 сдвинул начало на своё количество строк.

Ссылки:
- `banner_lines` — `crates/vect-ui/src/worker.rs`.
- `Opened.digest` — там же (`Arc<OnceLock<String>>` в структуре слота).

## Часть B — B6 (2026-09-22): окно «Строки»

Проблема: `NavItem::Strings` был placeholder'ом — клик по иконке
показывал только заголовок. Индекс строк образа (`vect_db::strings`)
уже существовал и использовался B4 для аннотации `.rdata`, но у
аналитика не было списка «все строки образа с фильтром/сортировкой».

Что сделано:
- `view::StrRow { addr, segment, len, kind: vect_db::StringKind, text }` —
  строка таблицы; длина в **байтах** (ASCII: chars, UTF-16: chars×2),
  без терминатора.
- `ViewState { strings: BTreeMap<u64, LoadState<Vec<StrRow>>> }` +
  `strings_of` / `set_strings_loading` / `set_strings` /
  `set_strings_failed` / `needs_strings_load`. Общий `catalog_version`
  переиспользуется — таблица пересчитывает индексы только при его
  изменении.
- `Msg::Strings { image_id, rows }` + `Msg::StringsFailed`,
  `Job::LoadStrings { image_id }` (Mid-priority, как LoadCatalog/Search).
- Обработчик `Job::LoadStrings` в worker: `slot_of(opened, id) →
  strings_of(&db, img)` (salsa memo, уже прогрето B4) → `StrRow`-список
  с сегментом через `parsed.sections()` lookup → `Msg::Strings`.
- `catalog_rows::{STR_COL_*, string_columns, StringsTableRow, string_rows}` —
  колонки Адрес | Сегмент | Длина | Тип | Текст. Сорт по любой; фильтр
  по тексту / сегменту / hex-адресу. Стиль: текст «яркий», остальное
  приглушено (как в других каталожных окнах).
- `ImageTables { strings: TableState }` — сортировка / выделение /
  прокрутка своей у каждой вкладки, дефолт — по адресу восходящий.
- `tools::strings_pane(ui, cx, view, filter, tables) -> Option<u64>` —
  тело окна, возвращает VA для перехода при клике / Enter / dblclick.
- `App::show_strings_section` — заполняет CentralPanel при
  `NavItem::Strings` (без tool_window, как placeholder до этого): заголовок
  `PaneStrings` + `strings_pane`; при переходе — `jump_to_va`. Дифферентно
  от Импортов/Экспортов, которые открываются как tool_window через кнопки
  в analysis_shell.
- Ленивая загрузка: при первом показе секции, если `needs_strings_load(id)
  && is_slot_open(id)` → диспатчим `Job::LoadStrings`. Слот-гейт `is_slot_open`
  (D3) гарантирует, что воркер держит образ.

Дизайн: строки — свойство образа (не проекта), живут рядом с
импортами/экспортами/типами в ViewState LoadState-картах. Msg::Strings
не пропускается в `recv_timeout` — тесту важен именно ответ строк.

i18n: 9 новых ключей — `PaneStrings`, `StringsEmpty`, `StringsLoading`,
`ColSegment`, `ColLength`, `ColKind`, `ColText`, `StringKindAscii`,
`StringKindUtf16`.

Тест `load_strings_returns_the_string_index_of_the_image` на
`strings-x64-Od.exe`: `Job::LoadStrings → Msg::Strings` с непустыми
rows; каждая — длина > 0, сегмент непустой, текст непустой.

Пред-существующий фейл `a_known_function_chunk_…block_starts` — не
связан с B6.

Backlog:
- Клавиатурная навигация по таблице → focus в листинг + подсветка
  выбранной строки на её `Data`-строке.
- Копирование текста строки в клипборд из контекстного меню.
- Фильтр по типу (ASCII / UTF-16) через чипы над таблицей.

Ссылки:
- `Msg::Strings` / `Job::LoadStrings` / handler — `crates/vect-ui/src/worker.rs`.
- `StrRow` + accessors — `crates/vect-ui/src/view.rs`.
- `strings_pane` — `crates/vect-ui/src/tools.rs`.
- `show_strings_section` — `crates/vect-ui/src/app.rs`.

## Часть B — B9a (2026-09-22): комментарии сохраняются в проект

Проблема: пользователь редактировал комментарий (`;` в keymap виджета),
`view.set_comment` хранил in-memory, `doc.patch_line_comment` показывал
мгновенно — но при закрытии образа или сессии комментарий терялся.
Переименование функции уже сохранялось через `Project::rename_function`;
для комментариев не было аналога.

Что сделано:
- **vect-project (redb-таблица)**:
  - `COMMENTS: TableDefinition<(u64, u64), &str>` — `(image_id, rva) → text`.
  - `KIND_COMMENT = "comment"` — новый вид op'ы в существующем `OpRow`;
    `text = ""` — маркер удаления в журнале.
  - `Project::set_comment(image_id, rva, text: &str) -> Result<()>` —
    trim, `""` снимает запись. Одна write-транзакция: append op + upsert
    (или remove) в `COMMENTS`.
  - `Project::comments() -> BTreeMap<(u64,u64), String>` — все
    комментарии; таблица отсутствует (проекты до B9a) — пустая карта.
  - `Project::comments_of_image(image_id) -> BTreeMap<u64, String>`.
  - `Project::undo` расширен: `match kind.as_str()` — `KIND_RENAME` откатывает
    overlay, `KIND_COMMENT` откатывает comments. Предыдущий текст
    восстанавливается; отсутствие — remove.
- **vect-ui/worker**:
  - `Job::SetComment { project, image_id, rva, text }` (High priority, как
    RenameFunction).
  - `Msg::CommentSet { image_id, rva, result }` — только для лога;
    UI применил комментарий оптимистично.
  - Обработчик: `Project::open + set_comment → Msg::CommentSet`.
  - `PanicFallback::CommentSet` — покрывает панику воркера.
- **vect-ui/listing_pane**: `on_listing_frame` на `ev.comment_edited` теперь
  дополнительно шлёт `Job::SetComment`, если проект открыт. RVA считается
  из VA через `view.image_base(image_id)`.
- **vect-ui/view**:
  - `pub fn image_base(image_id) -> Option<u64>` — прежде метод был
    приватным (`tab_bits`), теперь публичный для B9a.
- **vect-ui/app**:
  - `Msg::OpenedProject { comments: BTreeMap<(u64,u64), String> }` —
    новое поле; заполняется в `open_project_msg` через
    `Project::comments()`.
  - `pending_comments: BTreeMap<(u64,u64), String>` в App — комментарии
    ожидают открытия своего образа (base становится известен только на
    `Msg::Opened`, D3).
  - Обработчик `Msg::Opened` разгружает pending для этого image_id:
    RVA → VA через свежую base, кладёт в `view.comments`, удаляет из
    очереди.
  - Обработчик `Msg::OpenedProject` extends `pending_comments`.
- **vect-ui/worker Msg::OpenedProject** возит `comments` из
  `Project::comments()`.

Дизайн: RVA в проекте, VA в runtime. Salsa не хранит комментарии
(они пользовательская метаданные, не производные от байтов). Оптимистичное
применение: UI patches doc сразу, воркер сохраняет асинхронно; ошибка
записи → warn-log, но UI не откатывает — редкий случай (диск / lock).

Тесты `vect-project/tests/comments_test.rs` (5 штук):
- `comments_persist_across_reopen_and_are_indexed_per_image` — round-trip,
  разные image_id держат свои карты.
- `setting_empty_comment_removes_it` — trim() + пусто = delete.
- `undo_restores_previous_comment_text_or_absence` — Op-журнал даёт
  историю по каждой правке.
- `undo_after_delete_restores_the_text` — delete + undo = восстановить.
- `empty_project_has_no_comments_and_no_table_yet` — совместимость с
  проектами до B9a (нет таблицы `COMMENTS`).

Все vect-project тесты (23/23) зелёные; vect-ui гейт зелёный (пред-
существующий фейл `a_known_function_chunk_…block_starts` не связан).

Backlog (**B9b**):
- «Создать функцию здесь» (`P` в IDA) — новая фича: таблица
  `user_functions` в проекте, salsa input `user_seeds: Arc<[u64]>` LOW,
  `Job::AddUserFunction` + инкрементальный пересчёт `functions_of`,
  UI-хоткей + меню. Не блокер этапа: комментарии закрывают основной
  запрос по сохранению правок аналитика.
- Копирование комментария в клипборд, история last-edited.

Ссылки:
- `Project::set_comment` / `comments` / `undo` — `crates/vect-project/src/lib.rs`.
- `Job::SetComment` / `Msg::CommentSet` — `crates/vect-ui/src/worker.rs`.
- Диспатч из UI — `crates/vect-ui/src/listing_pane.rs`.
- `pending_comments` в App — `crates/vect-ui/src/app.rs`.

## Часть B — B9a+ (2026-09-22): полировка до продакшн-качества

Аудит B9a обнажил три сохраняющиеся дыры; закрыты в этом коммите.

### 1. Silent-fail при ошибке записи → toast + tracing::warn

Проблема: `Msg::CommentSet { result: Err }` шёл только в `tracing::warn!`.
Пользователь видел комментарий сохранённым; при reopen — пусто. Диск
полный, `.vectre` read-only, конкурентный lock — молча теряется.

Решение: обработчик `Msg::CommentSet` в App теперь дополнительно шлёт
предупреждающий тост через `toasts.push_warn(loc.t(Key::CommentNotSaved)
.replace("{err}", &err))`. Новый i18n-ключ `CommentNotSaved` в двух
локалях; `Key::ALL.len()` 204 → 205. Явное сообщение с причиной от
redb/FS: пользователь знает, что править или ретраить.

Revert (отзыв in-memory) сознательно НЕ делаем — правки после ошибочной
могут висеть на тех же данных, откат одной ломает семантику. Discord/
Slack тому пример: message stays with "not delivered" badge, а не
исчезает.

### 2. `pending_comments` → в ViewState, не в App

Проблема: `App::pending_comments` + два места логики (extend в
`Msg::OpenedProject`, drain в `Msg::Opened`). Utility state с
трансляцией живёт в App, хотя это внутренняя механика ViewState.

Решение: поле `ViewState { pending_comments: BTreeMap<(u64, u64), String> }`
+ `queue_pending_comments(map)`. `set_image_meta(id, bits, base)`
автоматически разгружает свою часть (`range((id,0)..(id+1,0))` в
BTreeMap — O(log n) начало + линейный проход по срезу). `set_project`
чистит очередь — старые image_id из другого digest.

App упрощён: `Msg::OpenedProject` → `view.queue_pending_comments(comments)`,
`Msg::Opened` → `view.set_image_meta(id, bits, base)` (без дополнительной
логики). −13 строк из app.rs, +18 в view.rs, чистый separation of
concerns.

`pending_comments_len` сделал публичным (не `cfg(test)`) — полезно для
DiagHUD и для UI-сигнала «нежданные RVA» (битый `.vectre` или digest
изменился).

### 3. UI-интеграционный тест `pending → set_image_meta → view.comment`

Два новых теста в `crates/vect-ui/tests/view_state_test.rs`:
- `pending_comments_drain_into_view_on_set_image_meta`: очередь на 4
  ключа (2× id_A, 1× id_B, 1× id_99 никогда не откроется). После
  `set_image_meta(id_A)` — 2 в очереди, `view.comment(id_A, base+rva)`
  видит переведённые. После `set_image_meta(id_B)` — 1 в очереди
  (только id_99). Повторный `set_image_meta(id_A)` не меняет счёт.
- `set_project_clears_pending_comments_of_the_previous_project`: после
  `view.set_project` очередь пуста — pending старого проекта не
  переносится.

Тесты защищают контракт, когда кто-нибудь тронет `set_image_meta`.

### Что осталось за скобками (осознанно)

- **Undo per-tab.** `Project::undo` глобальный — исторически так; per-tab
  требует поле current_image в проекте и меняет семантику для rename тоже.
  Не блокер, косметика UI.
- **Schema v4 с `Option<&str>` new**. Хак `text=""` контейнирован через
  `trim`; миграция схемы дороже пользы.
- **Cached Project handle.** `Project::open` mmap-дёшев, не bottleneck.
- **Debounce.** `ev.comment_edited` файрится на commit (Enter/blur), не
  на клавишу — не нужен.

### Гейт

- `cargo fmt --check -p vect-ui -p vect-project` — ok.
- `cargo clippy -p vect-ui -p vect-project --all-targets -- -D warnings` — ok.
- `cargo test -p vect-project` — 23/23 ok.
- `cargo test -p vect-ui --tests` — 30/30 integration ok; 284/285 lib
  (пред-существующий фейл `a_known_function_chunk_…block_starts` не
  связан).

Ссылки:
- `Msg::CommentSet` handler → toast — `crates/vect-ui/src/app.rs`.
- `ViewState::queue_pending_comments` / `set_image_meta` drain —
  `crates/vect-ui/src/view.rs`.
- Тесты — `crates/vect-ui/tests/view_state_test.rs`.
- `Key::CommentNotSaved` — `crates/vect-ui/src/i18n.rs`.

## Часть A — A14 (2026-09-22): Консоль на `egui_vtable::virtual_table`

Проблема: `console.rs` рисовал строки `ScrollArea::show_rows` + hand-painted
`row`/`level_badge`/`short_target`. Работало, но выпадало из архитектурной
консистентности (Функции/Сегменты/Импорты/Экспорты/Типы/Строки — все на
`virtual_table`); ресайз/скрытие колонок, единая тема, стандартный TSV в
буфер по Ctrl+C — недоступны.

Что сделано:
- `console.rs` полностью переписан на `virtual_table` + `TableState`.
- Колонки: `Время | Уровень | Цель | Сообщение` (i18n `ColTime` /
  `ColLevel` / `ColTarget` / `ColMessage`). Первые три `hideable`,
  сообщение — растягивается. Ресайз перетаскиванием разделителя.
- `TableConfig::auto_scroll_on_append = true` — follow-tail. Пока
  пользователь на дне, новые строки двигают прокрутку; прокрутил вверх —
  режим отключается, возврат на дно — включает обратно.
- `Selection::Multi` — родное shift/ctrl из виджета.
- `TableConfig::copy_to_clipboard = true` — TSV в буфер по Ctrl+C
  (виджет сам форматирует).
- Ctrl+A — эмулируем: `state.table.replace_selection(0..rows.len())`.
- `LogTableRow<'a>` — reference-only обёртка `{ entry: &LogEntry,
  tokens: &Tokens }`. Никаких аллокаций на строку.
- `filtered_version: u64` — bump'ится при смене фильтра/снапшота, идёт
  в `virtual_table` как `rows_version` для инвалидации внутренних
  кэшей сорта/фильтра.
- Смена level-filter → `state.table.clear_selection()` (индексы `rows`
  смещаются под фильтром; сохранить выделение по значению без `key()`
  нельзя, а log-entries стабильного id не имеют — как и до A14).

Level-badge → CellStyle. Крейт egui-vtable ещё не имеет
`CellKind::Badge { fg, bg, corner_radius }` — задачу вынесли в
`egui-custom-mods/docs/VECTRE-FEEDBACK.md` (следующее заведение). До
этого используется `CellStyle { fg, bg }`: ячейка уровня целиком
тонируется цветом уровня (низкая альфа фона + яркий текст `INFO`/
`WARN`/…). Той же палитрой, что старый pill-badge, минус скругление.
Читаемо, визуально сохраняет семантику.

Что упростилось:
- Убраны `row`, `level_badge`, `short_target` (был `fn`, стал
  `write_short_target` в `cell`), `copy_selection` (виджет делает TSV),
  ручная `selected: BTreeSet<usize>` + `select_anchor` (TableState
  держит).
- `format_ts` остался — используется `format_entry_line` (экспорт).

Что осталось:
- Экспорт лога и autosave — не тронуты (читают `state.cached`).
- Хоткей `` ` `` для toggle — в event_loop; не тронут.

Тесты (16 штук):
- Sizes / level filter / format_ts / snapshot revision / filter
  refresh с бампом версии — как раньше.
- Новое:
  - `selected_snapshot_indices_maps_through_filtered` — контракт
    перевода TableState-индексов в snapshot-индексы через `filtered`.
  - `write_short_target_trims_deep_paths_and_leaves_shallow_ones` —
    заменил `short_target_keeps_vect_prefix_accented`, проверяет
    трим `wgpu_core::device::global::something` → `…::global::something`
    и non-op на `vect_ui::app`.
  - `level_cell_style_carries_bg_and_fg_for_every_level` — каждая
    уровневая ячейка несёт и `fg`, и `bg`; временна́я — только `fg`.
  - `compare_time_is_chronological` — сорт по TIME эквивалентен
    `timestamp_unix_ms.cmp`.

i18n: 5 новых ключей (`ColTime`/`ColLevel`/`ColTarget`/`ColMessage`/
`ConsoleColumnsMenu`); `Key::ALL.len()` 205 → 210.

Дизайн-заметка: `virtual_table` даёт колонкам сортировку — для лог-
таблицы это спорно (естественный порядок хронологический). Оставили
`compare` работоспособным на всех колонках, чтобы пользователь мог
кликнуть по заголовку `Уровень` и сгруппировать warns/errors визуально;
кому не нужно — не кликнет.

Backlog в egui-custom-mods/VECTRE-FEEDBACK.md:
- `CellKind::Badge { fg, bg, corner_radius }` для настоящих pill-badge
  в лог/статус-таблицах.
- `TableConfig::select_all_shortcut: Option<KeyModifiers>` — сейчас
  Ctrl+A эмулируется потребителем; было бы честнее вынести в конфиг.

Гейт:
- `cargo fmt --check -p vect-ui` — ok.
- `cargo clippy -p vect-ui --all-targets -- -D warnings` — ok.
- `cargo test -p vect-ui --lib console::` — 16/16 ok.
- `cargo test -p vect-ui --lib` — 287/288 ok (пред-существующий
  `a_known_function_chunk_…block_starts` не связан с A14).

Ссылки:
- Новый `console.rs` — `crates/vect-ui/src/console.rs`.
- Колонки/цвета/сравнение — там же (`LogTableRow`).
- Feedback egui-vtable — `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`
  (запись добавлю в отдельном шаге; крейт не редактируем).

## F — стадия завершена (2026-09-22)

Все запланированные задачи `ida-parity` закрыты. Итоговая сводка:

### Что сделано (57 коммитов на `stage-ida-parity`)

**Часть A — UI-компоненты на egui-custom-mods (A11 → A14):**
- A11: Functions = `Имя | Сегмент | Старт | Длина`.
- A10: модалки на `egui-modal` (settings, project hub, sample offer, confirm).
- A12: Imports как DLL→функция дерево на `egui-vtree`.
- A13: вкладки образцов на `egui-tabs` (badges, close-glyph, overflow).
- A14: **Консоль на `egui-vtable`** с follow-tail (`auto_scroll_on_append`),
  level-badge через `CellStyle{fg,bg}`.
- S1: звуковой сигнал завершения автоанализа.
- L1a/L1b: листинг на `egui-listing` (декодер-токены, `ListingDoc`
  глобальный индекс, `DocSource`).

**Часть C — семена функций (C1 → C5):**
- C1: `pointer_table` переживает целые слоты (Rust-vtable size/align).
- C2: `data_pointer_seeds` sweep `.rdata`.
- C3: семена из TLS/CFG/SEH/EH-cont/scope через `rdex::pe_seeds`.
- C4: chained `.pdata`-фрагменты → чанки родителя, не функции.
  `lua-x64-O2` 1233→821 функций, PDB match 99.4%.
- C5: `xtask functions-audit` — метрика полноты + этот журнал.

**Часть D — параллельный пул и кадр (D1 → D3):**
- D1: воркеры реально параллельны — `Opened: Clone` + `slot_of`;
  **4.41× speedup** на 16 full-snapshot'ах, потолок 8× на 8 воркерах.
- D2: `Cow::Owned` move в `build_line` для pending-заглушек; `frame_ms`
  уже полностью в `Diagnostics` HUD (F12).
- D3: листинг живёт во время discovery — `Msg::Opened` + `slot_open`
  флаг + `build_chunk_linear` линейная развёртка до финального
  `Msg::Functions`.

**Часть B — контент листинга (B2 → B9a+):**
- B2: шапка функции — signature (`int fastcall parse(int rcx, int rdx) ;
  confirmed`) + preserved/frame/returns/tails + CODE XREF (callers) +
  CALL (callees). Через salsa (`signature`/`frame`/`call_graph`),
  memoized.
- B4: данные по типу — строки (`aName db 'text',0`), указатели
  (`dq offset name`), `RUNTIME_FUNCTION` в `.pdata`.
- B5: баннер документа — File Name / SHA-256 (лениво через
  `Arc<OnceLock>`) / Format / Imagebase / Entry / Sections / PDB /
  Diagnostics. + Author signature (Bundle 4-in-1).
- B6: окно «Строки» — `Адрес | Сегмент | Длина | Тип | Текст`, клик =
  переход, фильтр, сорт.
- B9a: комментарии сохраняются в `.vectre` (таблица `COMMENTS`, undo,
  reload на project open через `pending_comments` в ViewState).
- B9a+: полировка — toast на failure + encapsulate pending в View +
  UI integration тесты.

**Bundle 4-in-1 (2026-09-22, полировка перед F):**
- Author signature в banner (VectRE / Pl∀tonシ / Claude & Grok).
- CALL (callees) в header — bidirectional XREFs.
- `xref_meta` с `symbol_ref` — double-click по XREF/CALL навигирует.
- Сегменты default 7 строк — точная формула, ресайз сохраняется.

**B3 / B7 / B8** — покрыты L1a/L1b (виджет `egui-listing`).

### Ключевые метрики

| Метрика | Значение |
| --- | ---: |
| Всего коммитов на ветке | **57** |
| D1 parallel speedup (16 full snapshots) | **4.41×** |
| C-audit lua-x64-O2 (pdata/ours/missing/dangling) | 1065 / 821 / 0 / 0 |
| C-audit calls-x64-Od (то же) | 28 / 72 / 0 / 0 |
| C-audit vectre.exe (то же) | 13883 / 15106 / 0 / 10 padded |
| Клавиши IDA в листинге (G/N/;/X/Enter/Space/Esc/Ctrl+C…) | покрыто L1b |
| i18n-ключей `Key::ALL.len()` | 210 |
| `vect-ui --lib` tests | 288 total, 287 ok |
| `vect-project` tests | 23/23 ok |

### Известные failures (pre-existing, не блокеры merge)

1. **`vect-ui::worker::tests::a_known_function_chunk_has_a_header_symbol_refs_labels_and_block_starts`**
   — `label_ref 0x140028807 inside the chunk has a label line`. Фейл был
   ДО D1 (проверил stash-diff во время B4/A14). Связано с label handling
   в `line_build` (наследие L1a/L1b). Не в scope ida-parity.
   **Follow-up: label-handling audit.**

2. **`vect-cli::census_test::the_stage_gate_is_zero_refusals_on_every_sample`**
   — `C:\Windows\SysWOW64\notepad.exe: 2 отказов; первые: [(Fnclex, …),
   (Jmp_ptr1632, …)]`. Environmental drift: последний Win11 update
   поставил новый 32-bit notepad с инструкциями (`fnclex`,
   `jmp ptr16:32`), которых lifter не поддерживает. `vect-lift` в
   ida-parity не трогали.
   **Follow-up: расширить lifter x87 clear-exception + far jmp.**

### Backlog (реальные задачи после ida-parity)

- **B10** — hover tooltip с мини-превью функции по XREF/CALL клику. 3-5 ч.
- **B9b** — «Make function here» (`P` в IDA) — salsa `user_seeds`
  input + Job::AddUserFunction + инкрементальный discovery. Крупная фича.
- **UNWIND_INFO decoding** в B4 (сейчас показывается как pointer только).
- **C6** — 10 dangling на `vectre.exe` (real functions в неотслеженных
  vtable-массивах). Проверить паттерн.
- **egui-custom-mods feedback (VECTRE-FEEDBACK.md)**:
  - `CellKind::Badge { fg, bg, corner_radius }` — для настоящих pill в
    console и других status-таблицах (сейчас эмулируется через
    `CellStyle`).
  - `TableConfig::select_all_shortcut: Option<KeyModifiers>` — Ctrl+A
    без ручной эмуляции.

### Гейт F

- `cargo fmt --check` — ok (после `d7d88b8`).
- `cargo clippy --workspace --all-targets -- -D warnings` — ok
  (все 10+ крейтов).
- `cargo test --workspace --exclude vect-db` — 2 fail, оба pre-existing
  и вне scope ida-parity (см. «Известные failures»).
- `cargo test -p vect-project` — 23/23 ok.

Merge на `master` — `--no-ff` (сохранить историю ветки как отдельный
merge-commit; ~57 коммитов). Push сразу.
