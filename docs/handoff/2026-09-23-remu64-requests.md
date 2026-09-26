# VectRE → remu64 / rdex: запросы по итогам quality-hardening (2026-09-23)

Для агента remu64. VectRE сам в `../remu64` не правит; всё ниже — просьбы
дореализовать на стороне rdex/remu64. Каждый пункт: что нужно, зачем VectRE,
что у нас сейчас вместо этого, как проверить. Ветка VectRE:
`stage-quality-hardening`.

Контекст: аудит VectRE 2026-09-23 и исправления по нему (VectRE-ID в скобках —
для сверки с нашим планом `docs/superpowers/plans/2026-09-23-quality-hardening.md`).

---

## R1. Seed-читатели принимают уже разобранную таблицу исключений (IMG-5)

**Что.** `rdex::pe_seeds::scope_seeds`, `cxx_seeds` и
`pointer_tables_with_diagnostics` внутри заново читают `.pdata`. Нужны варианты,
принимающие уже разобранную таблицу (`&[RuntimeFunction]` / тип из
`pe_exception`), либо общий контекст «разобранные директории образа».

**Зачем.** VectRE теперь читает exports / `.pdata` / imports / delay-imports
один раз в `open_pe`. Остаток повторного разбора `.pdata` (до 3× на открытие) —
внутри этих трёх функций rdex. На больших образах (mshtml, 24 МБ) это заметная
доля времени открытия.

**Сейчас у нас.** Вызываем как есть; повторный разбор остаётся.

**Проверка.** Результаты новых вариантов байт-в-байт равны старым на корпусе
VectRE (`corpus_gate`) и на system32 (kernelbase, ntdll, shell32, mshtml).

## R2. Импорты и delay-импорты модуля в памяти (по образцу `read_pe_exports_from_memory`)

**Что.** `read_pe_imports_from_memory(&dyn MemoryTrait, base)` и
`read_pe_delay_imports_from_memory(...)` с потолками на число записей и длину
имён, как у экспортов (`MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH`).

**Зачем.** Модули минидампа сейчас в VectRE показываются **без импортов**:
`read_pe_imports`/`read_pe_delay_imports` принимают только `PeImage` из файла.
Для дампов это потеря имён IAT-слотов и call-target'ов.

**Сейчас у нас.** Пустой список импортов для модулей дампа; свой парсер писать
не будем (граница: «rdex — что это за байты»).

**Проверка.** На дампе процесса с notepad/kernelbase — те же импорты, что
`read_pe_imports` даёт для того же файла с диска (с учётом bound/forwarded).

## R3. Загрузка PE без чтения всего файла в память

**Что.** `PeImage::load_path` / `load_mmap` (memory-mapped или ленивое чтение
секций) — либо API, принимающий `impl Read + Seek`.

**Зачем.** `PeImage::load` требует весь файл в `Vec<u8>`. VectRE теперь лишь
ограничивает размер файла до чтения (`MAX_PE_FILE_SIZE = 2 × MAX_IMAGE_SIZE`,
IMG-12), но честное решение для больших образов — не держать копию файла.

**Проверка.** Одинаковый `PeImage` (секции, директории, релокации) при загрузке
из `Vec` и из mmap на корпусе; пиковая память на 100+ МБ образе.

## R4. Документированное соответствие `captured_ranges()` ↔ регионы `create_memory()`

**Что.** Явная гарантия (doc + тест), что каждый диапазон
`MinidumpLoader::captured_ranges()` лежит ровно в одном регионе памяти,
созданной `create_memory()`, — или итератор регионов с правами доступа.

**Зачем.** VectRE строит карту образа дампа по этим диапазонам и читает байты
через `bytes_at` одного региона. Пока соответствие не задокументировано, код
на нашей стороне оборонительный (режет по непрерывным кускам, IMG-8).

**Проверка.** Тест в rdex на дампах корпуса: каждый captured range целиком
внутри одного региона `create_memory()`.

## R5. Скорость поиска региона в памяти минидампа (горячий путь)

**Что.** Поиск региона по адресу в `MinidumpMemory` / `VmMemory` должен быть
O(log n) (отсортированный вектор + бинарный поиск или интервальное дерево) и
без аллокаций на чтение.

**Зачем.** После перехода VectRE на copy-on-write страницы (DB-2: не копируем
все исполняемые байты дампа в свои страницы) **каждое** чтение байта кода дампа
идёт через поиск региона rdex. На полном дампе процесса (10⁴–10⁵ регионов)
линейный поиск станет узким местом discovery/lift.

**Проверка.** Бенчмарк: 10⁷ случайных чтений `read(addr, 16)` по дампу с 10⁵
регионами; сравнить до/после.

## R6. Потолки на все объявленные счётчики (уже в плане rdex: wave 6 task 9)

**Что.** Напоминание: пункт 25 из `VECTRE-REQUESTS-STATUS.md` («ceilings on
every declared count»). Для VectRE особенно важны: число импортов/дескрипторов,
число записей `.pdata`, число блоков релокаций, число записей load-config
таблиц (CFG/SEH/TLS callbacks).

**Зачем.** VectRE разбирает недоверенные файлы; потолки на своей стороне мы
ставим, но первичный разбор — в rdex.

---

## Из архитектурного разбора VectRE (`docs/architecture/2026-09-23-architecture-review.md`, §6)

## R7. `FunctionMap` как вход анализа VectRE

**Что.** Стабильная форма `rdex::function_map::FunctionMap` (начала, границы,
`Evidence`, `Name` с рангом), пригодная как salsa-вход: `Arc`-обёртка, `Eq`,
дешёвое сравнение (например, хэш содержимого).

**Зачем.** Сейчас VectRE сам собирает семена и имена из `pe_seeds`,
`pe_exports`, `pointer_tables` — дублируя то, что `FunctionMap` уже делает
(2.8k строк доказательств и ранжирования, у нас не используются). Discovery
остаётся нашим (рекурсивный обход с CFG), **семена и именные факты — из rdex**.

## R8. Отмена, совместимая с токеном сессии

Во всех долгих API rdex (`vsig::Matcher::match_image`, построение
`FunctionMap`, сканы дампа) — отмена через `&dyn Fn() -> bool` или
`&AtomicBool`, чтобы VectRE связал её со своим `CancelToken` (закрытие вкладки
должно останавливать работу < 100 мс).

## R9. Семена типов (`TypeSeed`)

Прототипы Windows API (vcruntime, ntdll, kernel32…), MSVC/Itanium RTTI
(`rdex::rtti`), .NET-метаданные (`clr_metadata`), соглашение о вызовах из
unwind/пролога — как единый поток фактов `TypeSeed`. Межпроцедурный fixpoint
типов делает VectRE (граница 2026-09-22).

## R10. Один демангл на обе стороны

`rdex::demangle` (MSVC + Itanium + Rust) — единственный демангл. VectRE уберёт
свой из `vect-symbols`; если rdex закроет PDB через `pdb2`, туда же уйдут и
PDB-процедуры.

## R11. Стабильный фасад `rdex::facts`

Сейчас `vect-image` использует ~15 модулей rdex напрямую, `vect-ui` — ещё 3.
Просьба: модуль `rdex::facts` (или `prelude`) с версионируемым набором типов и
функций, на которые опирается VectRE, — ломающие правки ловятся в одном месте,
а VectRE импортирует только его.

## Приоритет (предложение VectRE)

R5 → R2 → R7 → R11 → R1 → R4 → R8 → R10 → R9 → R3 → R6.
База сигнатур (`vsig`) — отдельный документ
`docs/handoff/2026-09-23-remu64-sigdb-format.md`.

---

## Не к remu64 (для сведения)

- **rmcp:** продление TTL задачи по ходу (`tasks`), сейчас TTL считается от
  создания (MCP-8). Запрос в rmcp, не в remu64.
- Всё остальное из аудита VectRE исправляет на своей стороне; в частности
  дубль парсера экспортов дампа удалён — используется
  `rdex::read_pe_exports_from_memory` (спасибо за block A).

---

## R12. Dependency versions

Ревизия зависимостей VectRE 2026-09-23 (коммиты `build(deps): …` на
`stage-quality-hardening`; VectRE поднял sha2 0.11 и object 0.40 до
линий rdex, так что эти два дубля ушли). Манифесты `../remu64`
(`remu64`, `rdex`) прочитаны, не правились.

- **Устаревших прямых зависимостей нет.** remu64: `bitflags 2.13`,
  `bit-vec 0.10`, `iced-x86 1.21`. rdex: `minidump 0.27`, `object 0.40`,
  `memmap2 0.9`, `clap 4.6`, `colored 3.1`, `cpp_demangle 0.5.1`,
  `rustc-demangle 0.1.28`, `md-5`/`sha1`/`sha2 0.11`, `rayon 1.12` — всё
  последние версии на crates.io. Dev: `criterion 0.8`, `proptest 1.11` —
  тоже.
- **Дубликаты в графе VectRE, в которых участвует rdex** (ничего не
  просим, для сведения):
  - `itertools 0.14` ← `prost-derive 0.14` ← `minidump 0.27` (puffin
    тоже был на 0.14, но ушёл из VectRE 2026-09-26; 0.15 — у остальных). Уйдёт, когда prost перейдёт на 0.15;
    minidump 0.27 — последняя.
  - `scroll 0.13` (minidump) + `0.12` (`pdb2 0.10.2` у VectRE, последняя
    версия). Корень — pdb2, не rdex.
  - `bit-vec 0.10` (remu64) + `0.9` (naga/wgpu 30) + `0.8`
    (fancy-regex ← syntect). remu64 на самой новой линии; корни — wgpu и
    syntect.
- Единственное пожелание: когда `pdb` из git (фича `pdb-symbols`) будет
  заменён на crates.io-версию, держать `scroll` на линии minidump (0.13).
  VectRE собирает rdex с `default-features = false`, поэтому git-`pdb` в
  его графе сейчас нет.

---

## R13. `pointer_tables`: декодирование перекрытых записей `.pdata` не ограничено размером образа

**Вход.** fuzz `image_open` (cargo-fuzz, 2026-09-23), три `slow-unit-*`
одного вида, 245 768 байт каждый: x64 PE, `.text` 0x30000, `.pdata` из
1064 записей, отсортированных по `BeginAddress`, но каждая тянется почти до
конца `.text` (`begin 0x14d3, end 0x35acc`, …; сумма `end - begin` =
0x881d49b ≈ 143 МБ). Файлы не закоммичены (в `.gitignore` фаззинга);
лежат у VectRE в `crates/vect-image/fuzz/artifacts/image_open/`, по запросу
передадим. Воспроизводит синтетика: любая сортированная `.pdata`, где
записи перекрываются (`begin[i+1] < end[i]`).

**Где время.** `rdex::pointer_tables::pointer_tables_with_diagnostics` →
`scan::from_image`: и дверь с непустым `functions`
(`for function in functions` → `entry_at` → `chains.ranges_of` →
`Unit::decode`), и дверь с пустым срезом (`for (index, entry) in
module.functions` → `Unit::decode`) декодируют диапазон **каждой**
записи целиком. `seen` дедуплицирует только одинаковые primary, а у
перекрытых записей primary разные. Потолки не срабатывают:
`MAX_FUNCTION_DECODE_BYTES` (1 МиБ) — на функцию, а
`MAX_DECODE_BYTES_PER_IMAGE` (256 МиБ) выше 143 МБ, так что PE0063 нет.
Замер на `../remu64` `9a51739` (после R1), release, без ASan: 2,6–3,6 с
(непустой срез) и 2,7–3,9 с (пустой) на вход; под ASan фаззера — slow-unit.

**Что у VectRE.** `vect-image` передаёт в `pointer_tables` только
неперекрытые записи (`seeds::disjoint_functions`) и пишет в диагностику,
сколько отброшено: 6,5 с → 12 мс на этом входе; на корпусе (84 exe)
перекрытий нет, вывод не изменился.

**Просьба.** Ограничить работу внутри rdex, чтобы защищены были и другие
вызывающие (пустой срез, `pointer_tables_from_parsed` из R1): например,
перекрытая запись `.pdata` (spec: записи не перекрываются) — отказ PE00xx
с именем, или потолок декодирования на образ, привязанный к его размеру
(`min(256 МиБ, k × SizeOfImage)`), а не только абсолютный.

---

## R5: замер VectRE (2026-09-24, P5)

Наш горячий путь чтения байтов дампа: `PageSource::bytes_at` →
`Image::bytes_at` → `DumpImage::bytes_at` → `VmMemory::find_region` — это
`MinidumpMemory` напрямую. `remu64::CowMemory` VectRE не использует (grep
2026-09-24), так что остаток STATUS row 46 (общий `AtomicU64` в
`CowMemory::find_region`) нас не касается.

Бенч `crates/vect-image/tests/dump_read_bench.rs` (`#[ignore]`, release):
синтетический дамп из N диапазонов по 512 байт с шагом 4 КиБ, 10⁷ чтений
по 16 байт по случайным захваченным адресам (SplitMix64, фиксированное
зерно); rdex `0f426e9`:

| диапазонов | 1-й проход, нс/чтение | тёплый, 1 поток | 8 потоков (стена) |
|---:|---:|---:|---:|
| 10³ | 74 | 63 | 26 |
| 10⁴ | 195 | 181 | 45 |
| 10⁵ | 621 | 631 | 84 |

10⁵/10³ (тёплый, 1 поток) = 10×, при росте числа регионов в 100× — не
линейно; первый и тёплый проходы равны, то есть цена — не ошибки страниц.
Поиск у rdex уже идёт по плотному массиву начал (`starts`, 8 байт на
регион); остальное — промахи TLB и кэша на самих данных: 10⁵ регионов по
шагу 4 КиБ — 10⁵ разных страниц при случайных адресах, и это заплатил бы
любой читатель (у rdex на своём бенче 2,8–7,6×). Восемь потоков на одном
`Arc<Image>` масштабируются (7,5× на 10⁵). Аллокаций на чтении нет по
построению (срез в отображение, `find_region` — заём); счётчик
`GlobalAlloc` в тесте невозможен — у VectRE `unsafe_code = "forbid"`.

Макро-замер (`profile_open` на полном `.dump /ma`) не сделан: на машине нет
полного дампа. Просьб к rdex по R5 нет.

---

## R14. Пробелы фасада `rdex::facts` после интеграции R11/R2/R4/R7 (2026-09-24)

VectRE называет rdex только через `rdex::facts` (ограда
`crates/vect-image/tests/rdex_facade_only.rs`, коммит P1a; пин
`FACTS_VERSION` — вместе с R1). Сверено с `refs/facts/published` = `2d83fe3`
(версия 6) и HEAD `0f426e9`. Ниже — то, от чего наш код зависит «на один
метод» или что нужно следующим шагам, но чего в фасаде нет. Все — просьба
о реэкспорте (additive, новая версия фасада), не о новом коде, кроме п. 6.

**R11 follow-up (типы, которые наш код держит, не называя):**

1. `pe_image::MappedSection` — элементы `PeImage::sections()`; мы читаем
   `rva`, `mapped_size`, `name`, `characteristics` (`vect-image/src/pe.rs`).
2. `pe_image::ImageMemory` — ответ `PeImage::as_memory()`; уходит как
   `&dyn MemoryTrait` в `chain_parent` (`directories.rs`).
3. `remu64::memory::MemoryRegionRef` — ответ `MemoryTrait::find_region`
   (поля `address`, `data`; горячий путь `DumpImage::bytes_at`). Фасад уже
   реэкспортирует `MemoryTrait`, а его метод отдаёт этот тип.
4. Для P2c (именование слотов дескрипторов без таблицы имён, `PE0120`):
   `pe_imports_rebuild::{rebuild_imports_from_memory_typed, ExportsOf,
   RebuiltImports, PeImportsRebuildError}` (+ `iat_range_from_memory`, если
   это предполагаемый вход для `iat`). Сейчас VectRE пишет по модулю одну
   строку «N descriptors without a name table, M IAT slots unnamed» и ждёт
   этого, чтобы назвать слоты по экспортам модулей дампа.
5. (один шаг, не срочно) `pe_image::ImageSource` — если начнём различать
   `File`/`Dump` у `PeImage`.

**R7 follow-up:**

6. `FunctionMap` из `ParsedImage` (STATUS row 35 «Not shared yet»):
   `FunctionMap::of_parsed(&ParsedImage, Option<&TypeInfo>)` или аналог —
   чтобы карта при открытии (наш P7.4) не читала `.pdata`, экспорты и
   импорты второй раз после `ParsedImage`.
7. `HandlerNames` карты без delay-импортов (расхождение 5 HANDOFF §0 R7):
   у вас записан follow-up — подтвердите приоритет. До него VectRE держит
   свой `scope_seeds` с именами из delay-IAT (IMG-3) и объединяет.

**Замер P7.0 для сведения** (`crates/vect-db/tests/function_map_parity.rs`,
итоги — `docs/superpowers/plans/2026-09-24-rdex-integration.md` §7.5): на
kernelbase/combase/user32/shell32 587 наших `GuardEhContinuation`-семян — все
функции у нас и ни одного начала в карте; принимаем вашу сторону (точка
возобновления, не начало) и уберём их из доверенных в P7.3. На корпусе
карта находит 3 процедуры PDB, которых нет у нашего обнаружения
(lua-x64-O2, `DirectCall`).

**R13** (перекрытые записи `.pdata` в `pointer_tables`) остаётся открытым:
VectRE обходит его у себя (`disjoint_functions`), а с 2026-09-24 и в
пределе обхода обнаружения (`clamp_overlapping_bounds`: на варианте
fuzz-входа с `.text` из NOP — 45,4 с → 164 мс). Внутри rdex вызывающие
без такого фильтра (`pointer_tables_from_parsed` с полной таблицей и
дверь с пустым срезом) по-прежнему открыты этому входу; в
`VECTRE-REQUESTS-STATUS.md` R13 пока не записан.

**Статус на момент записи (HEAD rdex `402648d`, после написания R14).**
Пункты 1–4 уже в рабочем `main` rdex — фасад версии 7 (FACADE2:
`MappedSection`, `ImageMemory`, `MemoryRegionRef`, `rebuild_*` с их типами,
`iat_range_from_memory`) и 8 (`MappedSection` `#[non_exhaustive]`); пункт 6 —
`FunctionMap::of_parsed` (`0fc968d`). `refs/facts/published` — всё ещё версия
6, поэтому VectRE их не называет и пин `FACTS_VERSION` не ставит (пин 6 не
собирается против живого `../remu64` с версией 8). После публикации:
пин, переход `pe.rs`/`directories.rs`/`minidump.rs` на эти пути, P2c.

## R15. `pdata_start` в фасаде (2026-09-24)

**Что.** Вынести в `rdex::facts` функцию «где на самом деле начинается код
записи `.pdata`» (сейчас приватная `discover::pdata_start`: пропуск
`int3`-заполнителя в начале записи).

**Зачем.** VectRE перенял правило R7-(4) (начала `.pdata` в `int3`-заполнителе
сдвигаются) и вынужден держать копию в `vect-db` `queries::pdata_start`.
С функцией в фасаде копия удаляется, правило остаётся одним на обе стороны.

**Закрыто (2026-09-26).** Блок 10 фасада (FACADE3) реэкспортирует
`pdata_start`/`PdataStart`; копия в `vect-db` удалена, семена `.pdata` идут
через `rdex::facts::pdata_start` с окном 256 байт (RV-B, вместе с находкой 2:
RVA — от базы своего модуля, у дампа не от первого модуля).

## R16. Распаковка эмуляцией — «распакованный образ» (2026-09-24, стратегический)

**Что.** API, который запускает PE из точки входа в эмулируемой среде Windows
(уже есть `FunctionExecutor`, `install_windows_environment`) до условия
остановки и отдаёт **распакованный образ**:
- снимок памяти модуля (и выделенных им регионов) в момент остановки;
- кандидаты OEP с доказательствами (переход в память, записанную этим же
  запуском; W→X; исполнение в ранее пустой секции);
- журнал записей по регионам (кто/где/когда — адрес инструкции-писателя);
- восстановленные импорты (`pe_imports_rebuild` по IAT, заполненной
  загрузчиком-стабом), разрешённые через экспорты среды;
- причины остановки (OEP найден / бюджет инструкций / неизвестный API /
  исключение / антиэмуляционная проверка — с адресом);
- отмена (`CancelProbe`, R8) и бюджет инструкций/времени.

**Зачем.** Защищённые образы (пример владельца: `Engine.dll`, секции `.ncg*`,
48 МБ виртуально при 10 МБ в файле) статически пусты: код появляется только при
выполнении. Цель VectRE — «не сдаваться, а снять защиту»; собственный эмулятор
— наше преимущество перед IDA/Ghidra. VectRE откроет результат как слой
образа (PX-3) и прогонит по нему весь анализ.

**Связанное.** Антиэмуляционные проверки (PEB.BeingDebugged, NtGlobalFlag,
heap flags, RDTSC/QPC-тайминги, исключения-ловушки) — среда должна отвечать
как на живой машине (PX-6). Трассировка исполненных блоков функции как
отдельная дверь — для виртуализированного кода (PX-4).

**Проверка.** Корпус: свои образы под UPX и простым XOR/LZ-стабом с известным
оригиналом — снимок после распаковки совпадает с оригиналом по секциям кода,
импорты восстановлены полностью, OEP = точка входа оригинала.

## R17. Релокации и восстановление типов в фасаде `rdex::facts` (2026-09-25)

**Что.** Реэкспорт в `rdex::facts` (additive, новая версия фасада):
1. `pe_relocations::{relocation_blocks_of, RelocationSource, RelocationBlock}`
   и константы `IMAGE_REL_BASED_*` — обход цепочки base relocations по
   байтам директории (не только по `PeImage`: у модуля дампа директория
   читается из захваченных страниц).
2. `rtti::{recover_types_typed, recover_types_from_memory_typed, PeRttiError}`
   (и то, что их сигнатуры называют) — восстановление типов без сборки
   всей карты функций.

**Зачем.** Листинг VectRE (IDA-паритет, `quality-hardening`) показывает
указатели в данных по релокациям (`dd offset unk_X` даже там, где цель ещё
ничем не названа) и структуры RTTI/vftable именами rdex. Ограда
`crates/vect-image/tests/rdex_facade_only.rs` не пускает пути мимо фасада,
поэтому сейчас:
- обход цепочки — временная копия правила загрузчика в
  `vect-image/src/relocs.rs::pointer_sites` (блок `< 8` или длиннее остатка —
  отказ, `(SizeOfBlock - 8) / 2` записей, потолок `1 << 20` блоков); с (1)
  копия удаляется;
- RTTI — через `FunctionMap::of_with_type_recovery` (`data()`: `??_7`,
  `??_R0..4` с экстентами), то есть с полной сборкой карты функций модуля; у
  дампа — `PeImage::from_mapped_memory` + та же карта, лениво по модулю
  (замер: `Engine.dll` дампа 1,3 ГБ — 0,55–0,67 с, 9429 структур). С (2)
  карта не строится ради одних типов.

**Проверка.** `vect-image` `relocs::tests`, `vect-db`
`data_refs_test::relocated_slots_in_data_become_data_to_data_references`,
`vect-ui` `chunk_build::tests::msvc_rtti_vftables_and_unwind_info_render_as_named_structures`
— те же ответы после перехода на реэкспорт.

**Статус (2026-09-26, RV-B).** (1) закрыт блоком 10 фасада:
`relocation_blocks_of_typed`, `RelocationSource`, `RelocationBlock`,
`IMAGE_REL_BASED_*`. VectRE ещё не перешёл: `relocs::pointer_sites` —
прежняя копия; переход меняет текст отказов и принимает послабления rdex
с `LoadNote` — отдельный шаг со сверкой `relocs_test` и листинга. (2)
закрыт тем же блоком (`recover_types_*`); переход — тоже отдельно.

**Переход (1) сделан (2026-09-26, RV-F2).** `relocs::pointer_sites` зовёт
`rdex::facts::relocation_blocks_of_typed` над `PeImage` модуля
(`RelocationSource`); копия обхода удалена. Сверка: оба обхода — правило
`LdrRelocateImageWithBias` (блок < 8, длиннее остатка, хвост < 8, потолок
блоков — отказ; нечётный `SizeOfBlock` — принят), расхождений в поведении
нет — на 1929 входах (84 бинаря корпуса, 150 DLL System32, 60 SysWOW64,
1024 мутанта `fuzz/corpus/image_open`, 611 дампов `fuzz/corpus/minidump_open`)
слоты и число отказов те же, меняется только текст отказа (теперь rdex).
Просьбы к rdex нет. Выбор слотов из записей стал строже прежней копии
(своё, не rdex): запись за `HIGHADJ` — слагаемое, не слот; слот вне
`SizeOfImage` модуля отброшен и назван. `corpus_gate --nocapture` — вывод
тот же, что до перехода.

## R18. Демангл в фасаде `rdex::facts` (2026-09-25)

**Что.** Реэкспорт `demangle::{any, Demangled, DemangleError}` в
`rdex::facts` (additive). R10 уже сделал `rdex::demangle` единственным
деманглом обеих сторон, но в фасад он не вошёл.

**Зачем.** Листинг VectRE деманглит имена RTTI и строк-имён
(`.?AVFoo@@` → `class Foo`, `const Foo::`vftable'`), `vect_db::demangle`.
До реэкспорта вызов идёт через единственный разрешённый обход фасада —
`crates/vect-image/src/rdex_gap.rs`: ограда `rdex_facade_only` пропускает
там путь мимо `rdex::facts` только в строке с номером поданной просьбы и не
больше двух таких строк. С реэкспортом строка переходит на `rdex::facts`, а
переходник пустеет.

**Закрыто (2026-09-26).** Блок 10 фасада (FACADE3) реэкспортирует
`any`/`Demangled`/`DemangleError`/`Flavor`; `vect_db::demangle` зовёт
`rdex::facts::any`, `rdex_gap.rs` удалён; исключение ограды под него снято
(RV-A, 2026-09-26).

## R19. Разбор `UNWIND_INFO` и вид обработчика в фасаде (2026-09-26)

**Что.** Реэкспорт в `rdex::facts` (additive): `pe_exception::{read_unwind_info,
identify_handler_by_code, HandlerKind}` и то, что называют их сигнатуры.

**Зачем.** `vect-image` `directories::has_handler` читает сам один байт
`UNWIND_INFO` (`Version | Flags << 3`) и считает «с обработчиком» любую
первичную запись с `UNW_FLAG_EHANDLER`/`UHANDLER` — в том числе функцию, у
которой обработчик — голая проверка куки `/GS`. Из-за этого модель
`noreturn` VectRE не выводит `noreturn` у таких функций (ошибка в
безопасную сторону, но массовая на `/GS`-коде). С реэкспортом байт уходит,
а `HandlerKind` отделяет `/GS` от `__try`/`catch`.

**Проверка.** `vect-analysis` `noreturn` тесты и `vect-db` `noreturn_test` —
те же ответы на `__try`, больше выведенных `noreturn` на `/GS`-only.

## R20. Таблица секций модуля в памяти без копии образа (2026-09-26)

**Что.** Дверь фасада, отдающая таблицу секций модуля, отображённого в
памяти (`&dyn MemoryTrait` + база): `Vec<MappedSection>` (или срез
`IMAGE_SECTION_HEADER` с проверками), по образцу `mapped_headers` —
**без** `PeImage::from_mapped_memory` (он копирует `SizeOfImage`: треть
гигабайта на msedge.dll).

**Зачем.** `vect-image` `pe::module_section_spans` (листинг дампа режет регион
модуля по его секциям: `.text` — код, `.rdata`/`.pdata` — данные, даже когда
права страниц угаданы) сам читает таблицу за опциональным заголовком:
`mapped_headers` отдаёт `optional_header_rva` и `section_count`, а
`SizeOfOptionalHeader` и 40-байтовые записи VectRE разбирает своим кодом.
Сейчас это единственный разбор PE-заголовков на стороне VectRE; с дверью
он уходит. `MappedSection` уже в фасаде (блок 7).

**Проверка.** `vect-image` `minidump_test::listing_sections_of_a_dump_module_follow_its_section_table`
и `pe::tests::region_pieces_follow_the_first_section_like_the_linear_search`
— те же куски.
