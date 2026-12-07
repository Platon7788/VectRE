# VectRE → remu64 / rdex: запросы по итогам quality-hardening (2026-09-23)

Для агента remu64. VectRE сам в `../remu64` не правит; всё ниже — просьбы
дореализовать на стороне rdex/remu64. Каждый пункт: что нужно, зачем VectRE,
что у нас сейчас вместо этого, как проверить. Ветка VectRE:
`stage-quality-hardening`.

Контекст: аудит VectRE 2026-09-23 и исправления по нему (VectRE-ID в скобках —
для сверки с нашим планом `docs/superpowers/plans/2026-09-23-quality-hardening.md`).

---

## Сверка статусов 2026-09-27 (EXT-1)

Сверено с `../remu64/docs/VECTRE-REQUESTS-STATUS.md` на рабочем `main` rdex
`4407a1d` (он же `refs/facts/published`, фасад версии 11; `origin/main` =
`d25bd4a`). «У rdex» — последняя колонка их реестра; «у VectRE» — где
ответ rdex уже в нашем коде (хэш коммита VectRE) или почему ещё нет.
Новые и повторные просьбы этого раунда — в конце файла (R19′…R24; R25 — F12, 2026-09-29).

| № | У rdex | У VectRE |
|---|---|---|
| R1 | done (task R1) | в коде: семена scope/C++ EH и таблицы указателей — `*_from_parsed_with` над одним `ParsedImage` |
| R2 | done (task R2) | в коде: импорты модулей дампа (`imports_of_dump_module`) |
| R3 | queued — Phase 3 | ждём; PE читается целиком, потолок `MAX_PE_FILE_SIZE` |
| R4 | done (task R4) | в коде: секции дампа — ровно `captured_regions()` |
| R5 | done (task R5) | в коде; замер VectRE ниже («R5: замер VectRE») |
| R6 | = строка 25, queued — Phase 2 | ждём (потолки на счётчики — ваш task 9) |
| R7 | done (task R7) | частично: `function_map` — запрос только для чтения, имена rdex (`rdex_names`); семена обнаружения из карты — стадия P7.3 плана rdex-интеграции |
| R8 | done (task R8) | в коде: `Cancel` во всех `_with`-дверях; без двери — `rebuild_imports_from_memory*`, `thread_stacks_all` (повтор ниже) |
| R9 | in progress — T0, T1 merged; T2 pending review | ждём T3c–T5 для стадии CS (приоритет ниже) |
| R10 | queued — order pending owner | **закрыть**: демангл один — `rdex::demangle` через фасад (R18); у VectRE своего нет (ниже) |
| R11 | done (task R11) | в коде: ограда `rdex_facade_only`, пин `FACTS_VERSION == 21` (F22, 2026-10-14: `origin/main` 54394514 — ARCH-AUDIT-3a..d, HOSTREAD, FLAKE-ROOT; версия та же, подписи те же, ответы новые — отказ по незахваченной странице вместо нулей, `.pdata` только AMD64, `NoLibraryName`, `DelayDirectory`, `VTableEnd`/`TableEnd::NotRead`, `PE0046` Degraded; адаптировано: строки типов модуля — `vect_db::module_types_answer`, машина не та — Info, ворота без перезаписи; просьбы — R38; F21, 2026-10-11: блок 21 K3 + R30.2, additive, опубликован — `origin/main` 99ff51ef; карта данных модуля `rdex::data_map` (три двери, потолки `limits::MAX_DATA_*`, коды PE0244–PE0262) — запрос `vect_db::module_data_types` (раз на модуль, проекция в memo), типизированные глобалы в листинге, MCP `data_map`, строки карты с кодом — в диагностике образа; R30.2 — `DebugPayload::NotRead`/`FileOnly` — строка диагностики на запись, ключ PDB — единственная `RSDS`; до того F20, 2026-10-09: блок 20 R30, additive — каталог отладки образа/модуля `rdex::pe_debug` (R30.1), его отказ с кодами PE0236–PE0243 и типизированные двери (R30-CODES), `objects::ObjectExtent` для `Census::object_at`, `Census: Send + Sync`, цена переписи; адаптировано в DBG-1 (2026-10-09): `vect_image::codeview` удалён, ключ PDB — двери rdex файла и памяти, отказы с кодом — в диагностике образа; поднят с локального `main` f8c1d7c1 до публикации; `refs/facts/published` = 0f6148d4 — версия 19; до того F19, 2026-10-09: блок 19 K2 + WOW64-CTX + MODSRC, additive — перепись объектов дампа `rdex::objects`, контекст потока нужной ширины, набор модулей дампа; потребители — CLS / окно куч и первый читатель контекстов и набора модулей, сейчас не адаптировано ничего; поднят с локального `main` 0d93a343 до публикации; `refs/facts/published` = eb905e80 — версия 18; до того F18 — блок 18 PEB-TEB64, additive; F17, 2026-10-02: блок 17 K1, additive — кучи захваченного процесса `rdex::dump_heap`; потребитель — запрос `vect_db::dump_heaps`, строки отказов в диагностике образа, MCP `heaps`; поднят с локального `main` 9d126cfd до публикации; `refs/facts/published` = 534af005 — версия 16; до того F16 — блок 16 P4, additive — запрос виртуальных вызовов, потребитель CLS; F15 — блок 15 R27, breaking; F14 — блок 14 R25, breaking; F13 — блок 13 DEMANGLE-SIG, F12 — блок 12 FUZZ-F1) |
| R12 | answered (task DEPS) | — |
| R13 | done, awaiting review (task R13, rounds 1–3) | в коде: EXT-1 `99c1783` — `disjoint_functions` удалён, `PE0068` в диагностике |
| R14 | done (FACADE2/3) | в коде (п. 1–4, 6); п. 5 `ImageSource` не нужен — дамп различаем по `DumpMeta` |
| R15 | done (FACADE3) | в коде (RV-B) |
| R16 | в реестре нет | не дошла — повторяем без изменений (стратегическая, PX-стадии) |
| R17 | done (FACADE3) | в коде: (1) RV-F2, (2) EXT-1 `d2a163c` |
| R18 | done (FACADE3) | в коде (RV-A), `rdex_gap.rs` удалён |
| R19 | в реестре нет | не дошла; заменена **R19′** (ниже) |
| R20 | в реестре нет | не дошла; **повтор** ниже |
| R25 | done (task R25, facts 14) | в коде, F14: (1) проба GUI — `PeInspect::load_refusal` (`25c1d3d`), копия правила удалена; (2) заметки экспорта в `Image::diagnostics` (`b93f084`); (3) `PeExport::aliases` / `names()` — поиск, `Ctrl+G`, переход по `mod!name`, MCP `exports` (`b93f084`…`91b29ff`) |
| R26 | done (task R26 + fix round 1, `edc3a04c`, facts 14, additive); п. 2 = R25.2 | в коде целиком: п. 2 — F14 `b93f084`; п. 1, 3 — F26 (`da4ea9f`, `9cd12c5`, `86e65f4`) |
| R27 | done (task R27 + fix round 1, `42a5d05d`, facts 15, breaking: поля `DiskImageOptions` закрыты) | в коде, F15 (`1e953b8`): вид дампа держится как `DumpWithDiskImages`, строка о модуле без образа — из `disk_image_outcome(base)`, второй поиск убран; `DiskImageOptions` VectRE не строит; пин `FACTS_VERSION == 15` поднят с локального `main` до публикации (`refs/facts/published` = `22516bdf`, там ещё 14) |
| R37 / 2a2 | done (ARCH-AUDIT-2a2 + fix rounds 1, 2; FACTS 24, b16a00a8): `DumpFolder::load`, ключ `V2` и `V1` (наш 182338d7), коды PE0280–PE0289 | **закрыто**, F24+F25: папку читает rdex, наш разбор, окна и формула ключа удалены; хранилища образцов и записи проектов переносятся с `V1` на `V2` (`samples::resolve`, `Project::adopt_legacy_key`); R37.2 (кучи папки) — ещё нет |
| R39 | done, фаза A (FACTS 25, c9c2d49f): rdex на mshtml 1549 → 854 мс, фаза B снята (тёплое переоткрытие rdex не зовёт), `parallel` без выигрыша | **закрыто**, F24+F25: эпоха `vectre-cas-epoch/3` берёт `PRODUCER_DIGEST`, обход path-зависимостей rdex в `build.rs` удалён; замеры холодного открытия — раздел «F24+F25 — сделано» плана |
| R40 | принято: первая часть R31 (ресурсы, `VS_VERSIONINFO`) | ждём; ANSI в STR-2 не включён |
| R41 | принято (2026-10-20): семейство протектора/упаковщика — часть остатка R31, подсказки по распаковке — с R16 | ждём; у нас временно — подсветка секций навигатора по именам и заглушка протектора CRASH-CLM, уйдут после R31 + R41 |
| R42 | принято (2026-10-21): размер модуля v1 — по заголовку PE, когда `bytes` манифеста расходится с файлом (`PE0283` — заметка о дефекте манифеста); без поднятия FACTS, `PRODUCER_DIGEST` сдвигается | ждём публикации; у нас до неё — известная потеря COMCTL32 в RebornHiveFive/RebornInterlude (экспорты 188 → 0) |
| п. 19 (`module_image_from_disk`) | done (wave 6 task 8) | в коде: EXT-1 `5796b3e` — `memory_with_disk_images()` для дампов `MiniDumpNormal`; фасаду не хватает двух имён (**R24**) |
| п. 48 (первый `resolve_address` `PeSymbolizer` не отменяется) | open — решение владельца | VectRE `PeSymbolizer` не зовёт; нам не мешает |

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

**Закрыто у VectRE (2026-09-27, EXT-1, `99c1783`).** rdex ответил в
`d25bd4a` (`PE0068`, бюджет `MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage`).
`seeds::disjoint_functions` и его строка «N .pdata entries overlap…»
удалены, `pointer_tables_from_parsed_with` получает полную таблицу;
`clamp_overlapping_bounds` (предел обхода обнаружения) — наш, остаётся.
Находки `PE0068` идут в диагностику образа; rdex перечисляет до 64 на код и
итог «…and N more (of M)» — VectRE оставляет первую дословно, счёт
остальных и итог rdex (было 40 КБ баннера на slow-unit, стало 1,2–1,6 КБ).
Три slow-unit в release: 10–13 мс на открытие (у вас 6–10 мс).
`corpus_gate --test-threads=1` — вывод байт в байт как до перехода;
`rdex_parity` — 665/665.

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

**Переход (2) сделан (2026-09-27, EXT-1, `d2a163c`).** `vect_db::module_layout`
берёт RTTI из `recover_types_with` (PE) / `recover_types_from_memory_with`
(модуль дампа, без копии `SizeOfImage`), прочие структуры — из общей карты
`function_map` у PE и из карты модуля дампа с готовыми типами (двери без
карты для них нет — **R23**). mshtml.dll: раскладка 1,27–1,32 с → 0,17–0,18 с
(карта уже построена свёрткой имён); одни типы 109 мс против 740 мс карты с
восстановлением типов. Расхождение с прежним путём одно, в нашу пользу: на
адресе, где карта держит и vftable, и экспорт данных с тем же именем
(msvcp140 экспортирует 42 vftable'а), ваш `data()` оставляет экспорт (без
экстента) — мы теперь держим vftable с концом слотов. Если это не
намеренно в `FunctionMap::data()` (дедуп по `(start, name)` берёт первую
запись — `ExportedData`), возможно, стоит предпочесть `VTable`.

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

**Заменена R19′ (2026-09-27, ниже)** — до вас не дошла; R19′ шире.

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

**Повтор 2026-09-27.** В вашем реестре R20 нет — просьба до вас не дошла.
Повторяем без изменений: `pe::module_section_spans` по-прежнему читает
таблицу секций модуля дампа своим кодом. Для модулей `MiniDumpNormal` с
образом с диска (EXT-1) секции берутся из того, что отдаёт ваш вид
`memory_with_disk_images`, но у модулей с захваченными заголовками — по-старому.

---

# Раунд EXT-1 (2026-09-27): новые и повторные просьбы

Порядок — по тому, что ждёт следующая большая стадия VectRE: **CS** —
сводки функций (сохраняемые регистры, входы, «может записать», purge x86,
noreturn) как фундамент декомпилятора (`docs/superpowers/plans/2026-09-27-sequence.md`,
раздел «CS — граница с rdex»). Граница: факты о байтах — rdex, следствия
для программы (SSA, неподвижная точка по графу вызовов) — VectRE.

## R19′. Факты кадра из `UNWIND_INFO` одной дверью (заменяет R19)

**Что.** В `rdex::facts` дверь вида

```rust
frame_facts(memory: &dyn MemoryTrait, base: u64, function: &PeRuntimeFunction)
    -> Result<FrameFacts, FrameFactsError>
```

где `FrameFacts` (`#[non_exhaustive]`) — то, что `UNWIND_INFO` доказывает о
функции, **с цепочкой `UNW_FLAG_CHAININFO` уже свёрнутой** (первичная запись
и все фрагменты — один ответ):
- сохранённые целые регистры со слотами (`UWOP_PUSH_NONVOL` — порядок
  push'ей и смещение от входного `rsp`; `UWOP_SAVE_NONVOL[_FAR]` — смещение
  слота) и сохранённые xmm (`UWOP_SAVE_XMM128[_FAR]`);
- регистр рамки и его смещение (`UWOP_SET_FPREG`, `FrameRegister`,
  `FrameOffset`);
- размер выделения стека (сумма `UWOP_ALLOC_*` и push'ей), размер пролога
  (`SizeOfProlog`), версия (1/2), эпилоги v2 (`UWOP_EPILOG`), если есть;
- обработчик: есть ли `UNW_FLAG_EHANDLER`/`UHANDLER`, его RVA и **вид**
  (`HandlerKind`: голая проверка `/GS` отдельно от `__C_specific_handler`,
  `__CxxFrameHandler3/4`, `__GSHandlerCheck_SEH/_EH` — как уже умеет
  `identify_handler_by_code` / `resolve_handler_kind`);
- отказ — типизированный (`RUNTIME_FUNCTION_INDIRECT` не разрешён, код за
  `CountOfCodes`, `UWOP_SPARE_CODE`, цикл цепочки…), с кодом `PE00xx`.

**Либо** — если одна дверь не ложится на ваш дизайн — реэкспорт
существующего: `pe_exception::{read_unwind_info, UnwindInfo, UnwindCode,
UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UNW_FLAG_CHAININFO, HandlerKind,
identify_handler_by_code, resolve_handler_kind}`, `unwind::{virtual_unwind,
ContextPointers, epilogue_at}` и то, что называют их сигнатуры. Тогда
свёртку цепочки и сводку сделаем сами поверх ваших читателей (своего
разбора байтов не будет).

**Зачем.**
1. Стадия CS: «функция сохраняет rbx, rsi, rdi, r12–r15» из `UNWIND_INFO`
   x64 — *доказанный* факт, сильнее любого вывода по SSA; purge/`sp_delta`,
   рамка, выделение — входы сводки. Без двери VectRE будет выводить то же по
   коду, дольше и слабее.
2. `vect-image` `directories::has_handler` читает сам **один байт**
   `UNWIND_INFO` (`Version | Flags << 3`) и считает «с обработчиком» и
   функцию, чей обработчик — голая проверка куки `/GS`; модель `noreturn`
   такие функции не выводит (массово на `/GS`-коде). С `HandlerKind` байт
   уходит.
3. `vect-ui` `chunk_build.rs` (~стр. 855) держит свой декодер `UWOP_*` для
   листинга структуры `UNWIND_INFO` — копия вашего `UnwindCode`; с дверью
   (или реэкспортом `UnwindCode`) удаляется.

**Сейчас у нас.** Байт флагов в `directories.rs:227`; декодер `UWOP_*` в
`chunk_build.rs`; сохраняемые регистры — только из ABI по умолчанию.

**Проверка.** На System32 (kernelbase, ntdll, combase, mshtml) и корпусе
VectRE (`corpus/build/*-x64-*.exe`): для каждой первичной записи набор
сохранённых регистров и выделение равны тому, что даёт ваш
`virtual_unwind` из середины тела (регистры, которые он восстанавливает из
стека); `HandlerKind` на `/GS`-only функциях — `GsHandlerCheck`. У VectRE:
`vect-analysis` `noreturn` и `vect-db` `noreturn_test` — те же ответы на
`__try`, больше выведенных `noreturn` на `/GS`-only;
`chunk_build::tests::msvc_rtti_vftables_and_unwind_info_render_as_named_structures`
— та же разметка `UNWIND_INFO` без своего декодера.

## R20 (повтор). Таблица секций модуля в памяти без копии образа

См. R20 выше — без изменений (до вас не дошла).

## R21. Проба функции в эмуляторе — оракул сводок CS (за фичей `oracle`)

**Что.** В фасаде, за фичей `oracle` (не в сборке по умолчанию VectRE):

```rust
probe_function(
    process: &dyn ProcessTrait,      // или образ + среда, как у FunctionExecutor
    va: u64,
    abi: ProbeAbi,                   // Win64 / cdecl / stdcall / fastcall / thiscall
    sentinels: &ProbeSentinels,      // значения регистров и стека на входе
    budget: ProbeBudget,             // инструкции / время
    cancel: &CancelProbe,
) -> ProbeReport {
    regs_after,                      // все целые и xmm регистры на выходе
    sp_delta,                        // rsp после ret относительно входа
    stop,                            // Returned / Budget / UnknownApi { name } /
                                     // Exception { code, at } / Cancelled
    api_calls,                       // (va, модуль!имя) по порядку; без shim — помечены
}
```

Запуск с сигнальными значениями во всех регистрах и слотах стека,
остановка на `ret` к адресу-сигналу. Вызов API без модели (shim) — не
отказ: вызов записан как «не проверено», результат пробы для регистров,
которые этот вызов мог испортить, VectRE считает непроверенным.

**Зачем.** Оракул стадии CS: сводка VectRE утверждает «сохраняет rbx», «читает
rcx, rdx», «снимает 8 байт стека» — проба проверяет это на реальном
исполнении по сотням функций корпуса и System32 (как ваш оракул
`call_stack` сверяет раскрутку с хостом). Без неё ошибка сводки видна
только по плохому C.

**Сейчас у нас.** `oracle_mode64/32` сверяют лифтер по инструкции; на уровне
функции оракула нет.

**Проверка.** На корпусе VectRE (lua-x64-O2, calls-*, recursion-*) проба
каждой функции без API-вызовов возвращается `Returned`; сохраняемые
регистры по пробе ⊇ сохраняемых по `UNWIND_INFO` (R19′); `sp_delta` x86
`stdcall` = `N` из `ret N`. Отмена — за 100 мс, как R8.

## R22. Статические CRT-хелперы по форме кода

**Что.** Опознание по форме кода (как `identify_handler_by_code` для
EH-обработчиков) статически слинкованных хелперов CRT, у которых в образе
без PDB нет имени:
- `__chkstk` (x64: проба страниц стека по `rax`, `rsp` не двигает) и
  `_chkstk` / `_alloca_probe` x86 (**двигает `esp` на `eax`**: после вызова
  стек меньше на `eax` байт — без знания об этом анализ стека x86 врёт);
- `__security_check_cookie` (сравнение с `__security_cookie`, при
  несовпадении — `__report_gsfailure`, noreturn-ветка);
- `__GSHandlerCheck`, `__GSHandlerCheck_SEH`, `__GSHandlerCheck_EH` (уже
  есть как `HandlerKind` — нужен и как «эта функция — хелпер», не только как
  «обработчик этой записи»).

Ответ — `Vec<(rva, CrtHelper)>` по образу (или по карте функций), с
доказательством (какой шаблон совпал), отказ — по имени.

**Зачем.** Сводки CS: `__chkstk` не портит ничего, кроме `rax`/`r10`/`r11`;
`_alloca_probe` меняет `esp` на `eax` — особый эффект вызова, без него
кадр x86 после вызова теряется; `__security_check_cookie` — не noreturn, но
его ветка `__report_gsfailure` — noreturn. Сейчас без PDB это `sub_…` с
выведенной по SSA сводкой, часто неверной (`done=false` на вызовах).

**Проверка.** Корпус VectRE (MSVC `/GS`, `/O2`, функции с большим кадром)
против PDB корпуса: каждое опознанное — то, что называет PDB, и все
экземпляры из PDB опознаны; на System32 без PDB — ни одного опознания в
функции с другим именем по символам Microsoft (сверка через ваш symbol
store, как HOS).

## R23. Именованные структуры модуля без карты функций

**Что.** Дверь, отдающая то, что `FunctionMap::data()` называет **кроме
RTTI** — `_load_config_used`, таблицы Guard (`__guard_fids_table`, …),
`__safe_se_handler_table`, `_tls_used` и массив TLS-callback'ов,
`ExportDirectory`, экспортируемые данные, слоты IAT — без обхода
обнаружения: над `ParsedImage` (PE) и над памятью модуля дампа
(`memory, base`), с `_with`-вариантом под `CancelProbe`.

**Зачем.** После R17.2 `vect_db::module_layout` берёт RTTI из
`recover_types_*` без карты. Прочие структуры у PE приходят из общей карты
(её строит свёртка имён), а у **модуля дампа** VectRE по-прежнему строит
карту над его памятью (`FunctionMap::of_mapped_memory_with` с готовыми
типами) только ради этих десятков записей: копия `SizeOfImage` и обход на
модуль (`Image::dump_module_map`, удаляется с дверью).

**Проверка.** Для kernelbase, combase, msvcp140, mshtml (файл и модуль
дампа из тех же байтов): записи двери равны не-RTTI записям
`FunctionMap::of(...).data()` (те же `start`, `extent`, `name`, `kind`).
У VectRE — `facts_query_test::module_layout_equals_the_map_with_type_recovery`.

## R24. Образы модулей с диска — имена в фасаде

**Что.** В `rdex::facts`: `DiskImageOptions` (чтобы звать
`module_image_from_disk_with` со своими хранилищами и получать `PE0070`,
`PE0071`, `PE0077`) и `DumpWithDiskImages` — а у него, если можно:
1. **какой файл** стал образом модуля (путь и где найден: записанный путь /
   хранилище N) — `disk_image(base)` отдаёт `PeImage`, но не путь;
2. куски, которые вид отдаёт с диска (`served` у `DiskImage`), по модулю —
   сейчас VectRE узнаёт их, обходя `find_region` по страницам;
3. владеющий вариант (без заимствования загрузчика, например над
   `Arc<MinidumpLoader>`), который можно положить в структуру как
   `VmMemory`.

**Зачем.** EXT-1 (`5796b3e`) включил ваш вид для дампов `MiniDumpNormal`:
на реальном дампе `cmd.exe` 6 модулей из 6 пришли с диска — 20 289 записей
`.pdata`, 8 657 экспортов, 3 082 импорта вместо нуля. Без имён в фасаде
VectRE держит вид как `Box<dyn MemoryTrait>` рядом с загрузчиком
(`self_cell`), не может сказать аналитику, *какой* файл взят, и выводит
секции модуля обходом страниц. С (1) UI покажет путь, с (2) обход уйдёт,
с (3) — и `self_cell`.

**Проверка.** Дамп `MiniDumpNormal` своего процесса (как в вашем
`call_stack_host_oracle`): путь каждого модуля равен пути, который
`GetModuleFileNameExW` дал при записи; `served` модуля — его заголовки и
секции без `IMAGE_SCN_MEM_WRITE` минус IAT, те же, что `find_region`
отдаёт вне захваченного.

## R25. После перехода на фасад 12 (FUZZ-F1) — F12, 2026-09-29

VectRE перешёл на `FACTS_VERSION == 12` (ветка `stage-f12`): `Image::bytes_at`
— `Cow` (заём внутри куска, копия через край в нули), сканы секций —
отрезками и окнами, `relocation_blocks_typed`, `HeaderGeometry` — ошибка
открытия с вашим текстом. Ворота — PASS с прежними эталонами. Три вопроса
по краям миграции:

1. **`PeInspect` не видит отказ геометрии.** Проба образца в GUI читает
   заголовки `PeInspect::from_bytes` (без загрузки образа); образ с
   `ImageBase + SizeOfImage` за 2^64 она принимала, и отказ
   (`PeLoadError::HeaderGeometry`) приходил только после «Анализировать».
   VectRE повторил правило в пробе (тот же текст, тест сверяет его с
   загрузчиком), но правило — ваше. Просьба (additive): `PeInspect` отдаёт
   отказ загрузчика, который видно по заголовкам (`load_refusal()` или
   запись в `anomalies` с кодом `PE…`), — тогда проба не дублирует.
2. **`PE1014` фасаду не виден.** Строка FUZZ-F1 называет новую заметку
   `LoadNote::ExportNamesInZeroFill`, но дверь с заметками экспорта
   (`read_pe_exports_with_notes_typed`) — не в `rdex::facts`; через фасад
   (`read_pe_exports_typed`) заметку не получить. `PE1015` виден
   (`relocation_blocks_typed` отдаёт заметки). Просьба: дверь с заметками
   в фасад (additive) — или строка в §0, что `PE1014` внутренний.
3. **Вопрос: какое имя у экспорта с несколькими именами.** Фикстура
   VectRE (`exports_test::export_names_in_zero_fill_are_what_rdex_reads`):
   одна функция, `NumberOfNames` = 0x300 — первое имя `parse_header`,
   остальные слоты в нулях (указатель 0 → `MZ`, индекс ординала 0).
   `read_pe_exports_typed` отдаёт один экспорт с именем `MZ`:
   `parse_header` пропало. На враждебном входе это не беда, но у настоящих
   DLL бывают два имени на один ординал — какое из них отвечает rdex
   (последнее?), и не нужен ли `PeExport` со всеми именами (алиасы)?
   Поведение не новое (FUZZ-F1 его не меняет) — вопрос, не жалоба.

**Статус (2026-09-29, F14): закрыто целиком** — rdex task R25, фасад 14
(`139f3a46`), VectRE ветка `stage-f14`.
1. Проба зовёт `PeInspect::load_refusal()` и отвечает отказом загрузчика
   (`not a usable PE image: <его предложение>`); своя копия правила
   геометрии удалена. Голова пробы читается до `SizeOfHeaders` (не только
   до конца таблицы секций). Тест: проба и загрузчик на `cond-x64-Od` как
   есть и с тремя правками заголовка (конец за 2^64, `SizeOfHeaders`
   0x1400, `SectionAlignment` 0x200) — одинаковый `Ok` или одно предложение.
2. Экспорт читается `read_pe_exports_with_notes_typed` (модуль дампа —
   `_from_memory_with_notes_typed`); заметки — строками
   `export directory[ of <модуль> at <база>]: PE10xx: …` в
   `Image::diagnostics`, как заметки релокаций (F12b). Тесты: `PE1016`
   у файла и модуля дампа, `PE1014` у фикстуры п. 3.
3. `ExportedSymbol { name, aliases, … }`, `names()`, `is_named()`:
   функция называется главным (первым) именем; поиск по имени (`vect_db`
   `search`, CLI/MCP), `Ctrl+G`, переход по `mod!name` из C/листинга — по
   всем именам слота; MCP `exports` — поле `aliases`, окно Экспортов —
   `Alpha = Beta`. Фикстура п. 3 теперь даёт `parse_header` главным и `MZ`
   псевдонимом.

## R26. Заметки обхода релокаций и дыры вида с диска — F12b, 2026-09-29

VectRE (ветка `stage-f12b`, rdex `8307e8fb`) кладёт все заметки обхода
цепочки (`relocation_blocks_typed`, в т.ч. у отказа — `RelocationWalkError::notes`)
в `Image::diagnostics` с кодом, без выбора по коду. Строгий отказ
`SitesPastFile` приходит туда же своим текстом (тест: `.pdata` и `.edata`
отображают одни байты файла). Три вопроса:

1. **Ленивый срез обхода молчит.** `PE0134 relocation-sites-capped` пишется
   только в `PeImage::diagnostics` загрузки, которая переносит образ.
   Публичный обход (`relocation_blocks_typed`, `relocation_blocks_of_typed`)
   над ленивым образом (`from_mapped_memory*`: модули дампа, которые VectRE
   обходит сам ради слотов-указателей) сводит `RelocationWalk::Cut` в `Ok`,
   и срез не видно. Просьба (additive): обход сообщает о срезе. Подойдёт
   заметка в списке, который он уже отдаёт, или поле `cut: Option<(limit, omitted)>`
   в ответе. Тогда `PE0134` дойдёт до VectRE тем же путём, что `PE1015`.
2. **Повтор R25.2: дверь заметок экспорта не в фасаде.** Сейчас это
   единственная дверь rdex, заметки которой VectRE теряет
   (`read_pe_exports_typed` и `read_pe_exports_from_memory` отбрасывают
   `PE1004`…`PE1014`). Нужны `read_pe_exports_with_notes_typed` и
   `read_pe_exports_from_memory_with_notes_typed` в `rdex::facts`.
3. **`DumpWithDiskImages::stretch_at` отвечает `Unknown` на всё, чего не
   держит дамп.** Там, где нет ни захваченного диапазона, ни образа с диска,
   ответ мог бы быть `Absent { end }` до следующего из двух. VectRE обходит
   это сам (`DumpImage::next_held_after`: память дампа и свой список кусков
   с диска). Без этого обход отрезков у дампа с модулем без заголовков
   вставал на первой дыре. Просьба (additive, не срочно): вид отвечает
   `Absent`, когда знает, что байтов нет.

**Статус (2026-09-29, F14):** п. 2 закрыт вместе с R25.2 (фасад 14,
двери с заметками экспорта; в коде VectRE — см. статус R25). П. 1 и 3 —
открыты.

**Статус (2026-09-29, F26): закрыто целиком** — rdex task R26 и его fix
round 1 (`edc3a04c`, фасад 14 без смены версии, additive), VectRE ветка
`stage-f26`.
1. Срез обхода у потолка — последняя заметка
   `LoadNote::RelocationSitesCapped` (`PE0134`). VectRE ведёт строки обхода
   по `code()`/`Display`, без выбора и без `LoadNote::CODES` (это список
   поблажек загрузчика, `PE0134` в нём нет — юнит-тест `relocs`). Модули
   дампа обходятся лениво (`pointer_relocations`, `from_mapped_memory_with`
   читает все страницы модуля), поэтому их строки
   (`relocation directory of <модуль> at <база>: <код>: …`) попадают не в
   `Image::diagnostics` открытия, а в новый запрос `vect_db::image_diagnostics`,
   который читает баннер листинга; первый чанк спрашивает
   `pointer_relocations` раньше баннера, второго обхода нет. Копию `PE0134`
   из `diagnostics()` перенесённой загрузки VectRE не берёт (такой загрузки
   у него нет). По вашей оговорке (M1) у образа из памяти среза не бывает:
   маршрут кодонезависимый, срез придёт строкой, если появится.
   Исправление `HIGHADJ` в конце блока (I1) на наших образах ничего не
   меняет: 86 exe корпуса, 7 образов System32/SysWOW64, 4 дампа-семени —
   0 записей `HIGHADJ`, 0 отказов, 0 заметок, запас до потолка не меньше
   4428 записей; `rdex_parity` мастера на `edc3a04c` — все 665 полей равны
   эталону.
3. `stretch_at` вида с диска отвечает `Absent { end }`: `Image::stretches`
   шагает по ответу rdex, `DumpImage::next_held_after` и его список кусков
   удалены; тест `a_dump_knows_its_stretches_without_reading_pages` (скан
   модуля без страницы заголовков идёт за дыру) зелёный. Нарезка кусков с
   диска (`disk_pieces`) перепрыгивает `Absent` одним шагом, не по
   странице. Причина «нет образа» — строкой на модуль (см. R27: полный
   ответ поиска фасаду недоступен).

## R27. Причина «нет образа с диска» — F26, 2026-09-29

**Статус (2026-10-01, F15): закрыто** — rdex task R27 и его fix round 1
(`42a5d05d`, фасад 15) сделал вариант 2: вид хранит ответ своего одного
поиска по модулю, типом (`DiskImageOutcome`: `Found` / `NoFileMatches` /
`Refused(DiskImageRefusal)` / `NotSearchedYet`). У VectRE: `DiskView` — сам
`DumpWithDiskImages` (не `dyn MemoryTrait`); строка о модуле —
`NoFileMatches` → где искал (`PE0070`, первые четыре пути и счёт
остальных, хранилища за потолком), `Refused` → текст отказа rdex и код,
где он есть (`PE0077`, `PE0071`; `Unprobeable` и прочие — текстом),
`Found` без заголовков и `NotSearchedYet` — прямо, не молча. Два модуля на
одной базе — как вид: ищется только первый, о втором строка. Пин
`FACTS_VERSION == 15`.


R26.3 говорит: почему у модуля нет образа, отвечает
`module_image_from_disk_with` (`PE0070`, `PE0071`, `PE0077` — где искал,
какой файл отверг и почему). Звать её VectRE не может: второй аргумент,
`DiskImageOptions`, не в `rdex::facts` (ограда `rdex_facade_only`), а
`Default` у него — без `_NT_SYMBOL_PATH`, т. е. не тот поиск, что делал вид.
Сейчас VectRE повторяет поиск `module_image_from_disk` для каждого модуля
без образа и пишет строку `module image of <модуль> at <база> not read
from disk: …` — текст отказа у `Err`, «файла, совпавшего с записью дампа,
нет» у `Ok(None)`. Это второй поиск (у дампа с чужой машины — повторная
загрузка каждого несовпавшего файла) и без подробностей.

Просьба (additive), любое из двух:
1. **Повтор R24: `DiskImageOptions` в фасад** — тогда VectRE зовёт `_with`
   с `DiskImageOptions::new()` и пишет `Diagnostics` поиска как есть.
2. **Лучше (новое): вид хранит ответ поиска.** `DumpWithDiskImages` уже
   искал образ и держит «нет образа» до конца жизни; если он хранит и
   `Diagnostics` того поиска (например `disk_image_search(base) ->
   Option<&Diagnostics>`), второго поиска не нужно вовсе. Тогда в фасаде
   нужен и сам `DumpWithDiskImages` — это тоже R24 (сейчас VectRE держит
   его как `dyn MemoryTrait`).

## Приоритет R9 для CS

Из ваших срезов R9 стадии CS нужны раньше остальных: **T3c → T4 → T5a/T5b**
(число параметров импортов из метаданных Windows, кто чистит стек —
`__stdcall` vs `__cdecl` у импортов x86 — для DQ-10 «аргументы вызовов в
High» и purge x86 в сводках), затем T6; T7/T8 — после. Если это ломает
вашу зависимость между срезами — скажите, подстроимся.

**Вопрос.** NoReturn из метаданных WDK/Win32: кроме четырёх методов с
`DoesNotReturn` (ваш подсчёт) — есть ли ещё источник (`__declspec(noreturn)`
в заголовках SDK, `ExitProcess`/`RaiseException`/`FatalExit`…, атрибуты
`[DoesNotReturn]` в других winmd)? Модель `noreturn` VectRE сейчас держит
свой короткий список имён импортов; хотим брать его у вас.

## Повтор: отменяемые `rebuild_imports_from_memory*` и `thread_stacks_all`

Из плана rdex-интеграции (раздел R8): у `rebuild_imports_from_memory*`
(по модулю дампа) и `MinidumpLoader::thread_stacks_all` нет `_with`-двери с
`CancelProbe`. Они короткие (50–200 мс `thread_stacks_all` на дамп), но на
дампах в 10^4–10^5 регионов и сотни модулей (трек BD) — нет; VectRE
спрашивает пробу только после каждого вызова. Просьба — `_with`-варианты с
`ReadOptions`, контракт R8 (отмена — `Cancelled`, не частичный ответ).

## Закрыть R10

`rdex::demangle` — единственный демангл обеих сторон: VectRE зовёт
`rdex::facts::any` (R18, блок 10 фасада), `vect_db::demangle` — обёртка над
ним; своего демангла (и зависимостей `msvc-demangler` / `cpp_demangle` /
`rustc-demangle`) в крейтах VectRE нет. В вашем реестре R10 — «queued —
order pending owner»: просим отметить закрытым.

## R28. Демангл MSVC: `const` самого указателя у переменной — LST-1, 2026-10-03

VectRE (стадия LST, батч LST-1) показывает имена как IDA: короткая форма из
`msvc_structured` (фасад 13), полная — текст rdex. Сверка с IDA 9.2 на
`Engine.dll` дампа владельца (UE2, x86, 28 754 искажённых имени, 21 961 из
них IDA демангует): короткая форма совпала у 21 960. Расходится одно имя, и
расхождение — в тексте и в структуре rdex:

| имя | IDA / dbghelp | rdex |
|---|---|---|
| `?m_pLastAttrName@FL2XMLNode@@0PB_WB` | `private: static wchar_t const * const FL2XMLNode::m_pLastAttrName` | `private: static wchar_t const * FL2XMLNode::m_pLastAttrName` |

Последний `B` — класс хранения переменной (`const`): у указателя это `const`
самого указателя (`* const`), в структуре — `PointerType::qualifiers.is_const`;
у rdex он `false`, в тексте его нет. У не-указателя (`?COST_ITEM_SLOT_MAX@…@@2HB`
→ `int const …`) и у `QB_WB` (`?__FUNC_NAME__@?2??…@4QB_WB` → `wchar_t const *
const`) всё верно. Просьба: `const`/`volatile` класса хранения `A`–`D` на
указателе — в его `qualifiers` и в текст (поломка текста? — если `rdex_parity`
держит эталон dbghelp, он должен совпасть).

**Вопрос (не просьба).** `msvc` принимает имя с хвостом после конца
искажённого: `?Tick@AController@@UAEHMW4ELevelTick@@@Z_SEH` демангуется так
же, как без `_SEH` (такие имена ставит сама IDA меткам SEH; IDA их не
демангует). Два разных имени (`…@Z` и `…@Z_1`) тогда показываются одинаково.
Это намеренно (как `UnDecorateSymbolName`)? Если да — можно ли узнать, что
хвост был (например, `DemangleError`/флаг «съедено не всё»)? VectRE пока
показывает такие имена демангдом, как вы отвечаете.

## R29. Факт «секция упаковщика / протектора» с доказательством — MEM-1b, 2026-10-06

По желанию, не блокирует. VectRE (батч MEM-1b) исключает из межпроцедурного
анализа исполняемые области с признаками обфускации или протектора
(`vect_db::region_plausibility`): начала блоков CFG внутри инструкций
линейного разбора ≥ 0,5 % **и** редких/привилегированных/недопустимых
опкодов ≥ 5 на 1000. Калибровка: корпус и 571 область System32 — ни одного
исключения (≤ 0,1 % и ≤ 2,5); L2Reborn `L2.exe` `.smrt0/.smrt2` и AdenLand
`L2.exe` (VMP) `.aaz0/.aaz2` — исключены (1,7–3,8 % и 10–25), `.text` обоих —
нет. Решение строится только по нашему коду; второй свидетель снизил бы риск
ложного исключения на образах, которых в калибровке не было.

Просьба: факт по секции (и по региону модуля дампа) — «похоже на
упаковщик/протектор», с доказательством, которое rdex видит без нашего CFG:
энтропия секции, сигнатуры известных протекторов (VMProtect, Themida,
Enigma, UPX и т. п.), права RWX, вход образа в секции с нестандартным
именем, расхождение `SizeOfRawData`/`VirtualSize`, импорты, достроенные в
рантайме. Форма — как у остальных фактов фасада (вид + доказательство +
уверенность); VectRE покажет его рядом со своими признаками в окне
«Диагностики → Области кода» и, при согласии с нашим решением, — в
доказательстве исключения. Наш классификатор от ответа не зависит.

## R30. CodeView (RSDS) запись отладочного каталога в фасаде — INT-1, 2026-10-08

По желанию, не блокирует. Стадия качества C (коммит `cb2a2180`) добавила в
VectRE временный читатель `vect_image::codeview` (`crates/vect-image/src/codeview.rs`):
каталог отладки PE (запись 6) — не больше 4096 записей по 28 байт, полезная
нагрузка RSDS не больше 64 КиБ — даёт GUID, age и имя PDB, по которым
`vect-db` сверяет PDB рядом с образом (несовпадение GUID/age — отказ с
диагностикой, а не тихая загрузка). Фасад rdex отдаёт геометрию каталога,
но не саму запись, поэтому это разбор PE на нашей стороне — против правила
«разбор формата — rdex».

Просьба: факт «отладочная идентичность образа» — `Option<CodeView { guid,
age, pdb_path }>` по PE и по модулю дампа (как остальные факты: отказ с
кодом при битом каталоге — отдельно от «записи нет»). Когда он появится,
VectRE удалит свой читатель и возьмёт факт; до тех пор адаптер помечен
временным в шапке модуля.

**Статус (2026-10-09, MCP-2): не закрыто — читатели вне фасада.** rdex
сообщил, что R30 опубликован при FACTS 18 (handoff `../remu64/docs/VECTRE-HANDOFF.md`,
PE-читатели, п. 6): `read_pe_debug_directory(&PeImage)`,
`read_pe_debug_directory_from_memory(&dyn MemoryTrait, base)` →
`Result<Vec<DebugEntry>>`, `DebugPayload::CodeView(PdbInfo { guid, age,
filename })`. Проверка на `../remu64` main `089bae66` (FACTS 18): все пять
имён (`DebugEntry`, `DebugPayload`, `PdbInfo` и оба читателя) реэкспортированы
только из корня крейта (`rdex/src/lib.rs:144`), **в `rdex::facts` их нет**
(`rdex/src/facts.rs` — ни `pe_debug`, ни `DebugEntry`). Ограда VectRE
`crates/vect-image/tests/rdex_facade_only.rs` пропускает только
`rdex::facts::…` и исключений не имеет, поэтому `vect_image::codeview`
остаётся до реэкспорта.

Просьба R30.1: реэкспорт `DebugEntry`, `DebugPayload`, `PdbInfo`,
`read_pe_debug_directory`, `read_pe_debug_directory_from_memory` (и
`MAX_DEBUG_ENTRIES`, `MAX_DEBUG_PAYLOAD_SIZE`) в `rdex::facts` — аддитивно,
FACTS 19; заодно — код отказа у `Err` (сегодня — текст без кода). План
VectRE на день реэкспорта (готов, ничего не ждёт, кроме фасада): файл —
`read_pe_debug_directory`, модуль дампа — `…_from_memory`; три состояния
раздельно (`Ok(vec![])` — каталога нет; `Ok` без `CodeView` — нет RSDS,
не-RSDS CodeView приходит как `Other`; `Err` — битый каталог → диагностика
с нашим временным стабильным кодом до кодов rdex); два RSDS, не согласные
между собой, — отказ, не выбор; PDB рядом — по GUID и age, как сейчас;
`codeview_test` и `pdb_attachment_test` — поведение то же или объяснено.

**Статус (2026-10-09, DBG-1): закрыто.** R30.1 и R30-CODES пришли в
FACTS 20; `vect_image::codeview` удалён. Ключ PDB PE-файла —
`read_pe_debug_directory_typed`, модуля дампа —
`read_pe_debug_directory_from_memory_typed`; отказ — строкой диагностики
образа `debug directory[ of <модуль> at <база>]: PE02xx: …` (через
`PeDebugError::to_refusal`, без выбора по коду). Сверка до/после на
корпусе, System32, SysWOW64, drivers и модулях дампов `<private-input>`
(7 005 PE): ключи и найденные PDB совпали везде, расхождения — только в
пользу байтов (`crtdll.dll` SysWOW64: CodeView `NB10` вне образа — у нас
был текст «invalid location», у rdex «записи RSDS нет»; `ntdll.dll`,
выгруженный из памяти L2 (4 файла): в каталоге отладки — UTF-16 текст, у
нас было «нет ключа», у rdex — `PE0241`). Дверь по памяти на 209 модулях
двух дампов L2Reborn: 39 ключей = ключ файла по записанному пути, 163 = ключ
файла из SysWOW64 (WoW64: дамп пишет путь System32), 1 модуль без
захваченного заголовка (`PE0236`, у файла RSDS нет), 6 файлов нет на этой
машине.

## R30.2. Ключ PDB не должен падать от чужой записи каталога — DBG-1, 2026-10-09

По желанию, не блокирует (отправлено rdex, `remu64-77`). Публичные читатели
каталога отладки — «всё или ничего»: одна запись другого типа с полезной
нагрузкой сверх `MAX_DEBUG_PAYLOAD_SIZE`, вне `SizeOfImage` или на
незахваченной странице отказывает весь каталог — и вместе с ним ключ
`RSDS`, хотя его байты целы. Прежний читатель VectRE записи других типов не
проверял и ключ в таком случае находил. На сверке DBG-1 (7 005 PE и 209
модулей дампов) таких случаев **0** — потерь нет; на частичном дампе или
образе с большим `FPO`/`MISC` они будут.

1. **Просьба — волна 6 `DebugPayload::NotRead { size, refusal }` в публичных
   читателях**, с разделением по уровню (аддитивно: `DebugPayload` уже
   `#[non_exhaustive]`):
   - ошибки уровня каталога остаются отказом целиком: `PE0236`, `PE0237`,
     `PE0238`, а также диапазон самого каталога или 28 байт собственной
     записи — вне диапазона или нечитаемы;
   - ошибки уровня нагрузки (`PE0239`…`PE0243` с `DebugRange::Payload`)
     становятся `NotRead` у своей записи с типизированным кодом; заголовок
     записи (`kind`, `rva`, `file_offset`, `size`, `time_date_stamp`)
     по-прежнему в ответе.
2. **Альтернативы и почему нет:**
   - фильтрованная дверь `read_pe_codeview*` чинит только ключ и добавляет
     вторую дверь к тем же байтам;
   - отдельный список отказов рядом с записями теряет пару «запись — её
     отказ»;
   - ничего не делать — ломает инвариант «ключ, чьи байты целы, найден» на
     частичных дампах.
3. **После (1)** `PeSymbolizer` пусть берёт публичный читатель:
   `pe_symbolizer.rs:444` `.unwrap_or(None)` молча глотает отказ уровня
   каталога — его надо назвать, а не превращать в «PDB нет».
4. **Вопрос.** Нагрузка с `AddressOfRawData == 0` (только в файле — старые
   `NB10`/`RSDS`) приходит пустым `DebugPayload::Other` с `file_offset`.
   Дверь по файлу могла бы читать её из байтов файла, если `PeImage` их
   держит; иначе — пометить «только в файле, не прочитано». Сегодня это не
   отличить от пустой нагрузки. На сверке DBG-1 такая запись CodeView одна
   из 7 005 PE: `SysWOW64/crtdll.dll`, `NB10` по `PointerToRawData` 0x24600 —
   ключом `RSDS` она не стала бы, но различие «пусто» / «не прочитано» в
   ответе нужно.
5. **Ожидаемые тесты:**
   - целая `RSDS` + `FPO` сверх потолка + незахваченная страница `POGO` →
     ключ и два `NotRead` (`PE0241` и `PE0243`);
   - ошибки уровня каталога по-прежнему отказывают целиком;
   - две `RSDS` остаются двумя записями (выбор — у потребителя: у VectRE две
     разные `RSDS` — не ключ).

VectRE возьмёт (1) без изменения своего правила: ключ — единственная
`RSDS`; `NotRead` у записи — строка диагностики образа с её кодом, как
отказ сегодня.

**Статус (2026-10-11, F21): закрыто.** R30.2 пришёл в FACTS 21 (опубликован,
99ff51ef) ровно как просили: (1) `DebugPayload::NotRead { size, refusal }` у
записи, отказ каталога и записи — по-прежнему весь ответ; (3)
`PeSymbolizer::debug_directory_refusal`; (4) `DebugPayload::FileOnly { size,
file_offset }`. У VectRE (`vect_image::debug_dir`): ключ — единственная
различная `RSDS` среди прочитанных записей (правило то же); `NotRead` —
строка `debug directory[ of <модуль> at <база>]: <код>: …` (отказ rdex как
есть), `FileOnly` — строка без кода уровня info. Тесты: отказ записи
назван с кодом и номером, целая `RSDS` рядом с плохой записью POGO и рядом с
`FileOnly` — ключ, незахваченная нагрузка модуля дампа — `Ok(None)` и
`PE0243` с модулем и базой.

## R31–R35, повтор R16 — RX-INV, 2026-10-10

Отправлено rdex (remu64-77) 2026-10-10 с согласия владельца; разбор — `docs/superpowers/plans/2026-10-10-rx-inv.md`.

**Статус:** приняты в очередь rdex (их `VECTRE-REQUESTS-STATUS.md`, строки 61–66), место — после R9 T5. R31 — одна дверь `inspect_file` + вариант по `ByteSource` (не R31-alt), за ней вариант по памяти модуля дампа (закрывает R29); R32–R35 — как написаны, с вариантами по памяти дампа и типизированными отказами; R34 — `Budget` из словаря remu64, `CancelProbe` из `rdex::cancel`, после R21. Порядок rdex по нашей просьбе: K3 → ARCH-AUDIT → FACADE4 (R19′, R20) → R9 T3–T5 → K2-UNWIND → K5 → K4 → K6 → K7. Строка R24 у rdex отмечена сделанной (FACTS 15).

**R31. Паспорт образца одной дверью (additive).**
*Что.* `inspect_file(&[u8]) -> SampleFacts` и вариант по ограниченным чтениям
файла (`Read + Seek` или `ByteSource`, без чтения целиком: GUI-проба не
грузит файл). Поля: `rich` (`RichHeader` с `checksum_ok`), `rich_hash`,
`imphash`, `authentihash` (SHA-256), подписанты из таблицы сертификатов
(без проверки цепочки), `security` (`SecurityFeatures`), `anomalies`
(`Anomaly` с кодом и секцией, энтропия, `packer_family`), `overlay`,
`checksum_matches`, `clr` (`ClrHeader`), `version_info` (разобранный
`VS_VERSIONINFO`: `VS_FIXEDFILEINFO` и `StringFileInfo` по языкам), сводка
ресурсов (типы и счётчики, `embedded_images`), `refusals: Diagnostics`.
*Запасной путь R31-alt:* реэкспорт `RichHeader`, `RichEntry`,
`SecurityFeatures`, `Anomaly`, `ClrHeader`, `DynamicRelocationTable`,
`DigestAlgorithm`, `PeCertificate`, `PeResource`, `StringTable`,
`EmbeddedImage`, `PeProvenanceError` и функций `read_pe_certificates`,
`read_pe_resources`, `string_tables_with_diagnostics`, `embedded_images`.
*Зачем.* Паспорт INFO-1, PX-1; удаление самописного обхода ресурсов в
`sample_probe.rs`. Закрывает R29 для PE: аномалии — второй свидетель
`region_plausibility`; для области модуля дампа — то же по памяти.
*Проверка.* Поля равны вызовам существующих читателей на корпусе и System32;
у GUI-пробы чтение ограничено (нет чтения файла целиком).

**R32. Таблицы переходов функции в фасаде (additive).**
`jump_tables_in_with_diagnostics` (и вариант над `ParsedImage` / памятью
модуля дампа) с `JumpSite`. *Зачем:* второй свидетель для `switch` в CFG
VectRE; расхождения — диагностика, а не замена. *Проверка:* на корпусе
VectRE число таблиц, где свидетели расходятся, печатается воротами
`structure_gate`.

**R33. Структура C++ EH и SEH x64 в фасаде (additive).**
`FuncInfo3`/`FuncInfo4` (try-блоки, catch с типом по RTTI, ip→state,
unwind-действия, разделённые сегменты) и `SehTargets`/`SehFunction` (scope-
таблицы с диапазонами `__try`, обработчики, `ScopeRecognition`). Вариант по
памяти модуля дампа. *Зачем:* `try/catch` и `__try/__except/__finally` в C
(CS/DQ). Сейчас VectRE видит только семена funclet-ов. *Проверка:* PDB
корпуса (`S_TRAMPOLINE`/funclet-ы, `/EHsc`-свидетели) и число try-блоков на
System32.

**R34. Дверь исполнения в фасаде (после R21, additive, за фичей `emulate`).**
Узкая, не весь `FunctionExecutor`: `emulate_call(process: &dyn ProcessTrait,
va, abi, args: &[Arg], budget: Budget, cancel: CancelProbe) -> Emulated {
stop, return_value, sp_delta, api_calls, written: Vec<(va, bytes)>,
read_uncaptured, diagnostics }`. Все типы `#[non_exhaustive]`, остановка
типизирована (`Returned`, `Budget`, `UnknownApi { name }`, `Exception
{ record }`, `Cancelled`, `Unmapped`). *Зачем:* EMU-2..4, PX-2. *Проверка:*
свидетель с известными декрипторами (EMU-0), бюджет и отмена ≤ 100 мс.

**R35. Номера syscall из заглушек `ntdll` образа или дампа (additive).**
`syscall_numbers(ntdll: &PeImage | память модуля) -> Vec<(u32, String)>` по
форме `mov eax, imm32; … syscall` (x64) и `mov eax, imm; call [edx]`/
`Wow64Transition` (x86), с отказом на непохожих заглушках. Это «что за
байты». *Зачем:* прямые `syscall` в образце (типично для малвари и
античитов) получают имя `Nt*` в листинге и C. *Проверка:* хостовый `ntdll`
против публичных таблиц для этой сборки.

**Повторы (уже поданы, не сделаны):**
- **R16** — распаковка эмуляцией. В реестре rdex её нет: «не дошла».
  Переслать с ссылкой на EMU/PX-2.
- **R19′, R20** (FACADE4) — поднять в очереди rdex перед K3c–K8: CS.
- **R9 T3–T5** — прототипы и стек-очистка импортов для CS (в очереди rdex
  пункт 6, не начат после T2).
- **R21, R22, R23** — без изменений. R23 закрывает куку и `_tls_used` (№ 6).
- **R29** — указать rdex, что `pe_anomalies` уже почти ответ: нужен
  реэкспорт (R31) и вариант по области модуля дампа.
- **Реестр rdex, строка 59 (R24):** отметить как сделанную в FACTS 15
  (`DumpWithDiskImages`, `DiskImageOptions` в фасаде). Реестр отстал.

## R36. Кучи: индексы места и стоимость обхода — UI-5, 2026-10-11

Окно «Кучи» VectRE (UI-5) стоит на `walk_dump_heaps`, `place_at`,
`block_at` и переписи K2 (`census_of_dump`, `Census::object_at`). Все
ответы rdex показаны как есть; двух вещей не хватило.

**R36.1. Индексы блока в ответе места (additive).** `HeapPlace::Block`
отдаёт ссылки `(&Heap, &HeapBlock)`; окну нужна строка таблицы (индекс
кучи в `DumpHeaps::heaps` и блока в `Heap::blocks`). Сейчас VectRE ищет их
`ptr::eq`-проходом (O(n): на куче L2Reborn 197 880 блоков). Просьба:
`DumpHeaps::block_index_at(addr) -> Option<(usize, usize)>` (та же
логика, что `block_at`: лист, затем контейнер) — индексы у rdex уже есть
(`Entry`). *Проверка:* для каждого блока корпуса `block_index_at(b.address)`
указывает на него же.

**R36.2. Стоимость обхода — уточнить замер (вопрос).** Модульная дока
`dump_heap` (и наш `vect_image::heaps`) называет 7–25 мс на дампах 1,3 ГБ.
Замер UI-5 на `<private-input>` (1,6 ГБ, 18
куч, 201 148 блоков), release: прямой `walk_dump_heaps` на свежем
`MinidumpLoader` — **2,03 с** (страницы файла не в кэше ОС, машину делила
чужая сборка); тот же обход заданием пула VectRE после открытия образа —
**29,5 мс**. Похоже на холодный mmap, а не на алгоритм; просьба указать в
доке, на тёплых или холодных страницах цифра, — от этого зависит, нужен ли
потребителю прогресс (VectRE его показывает в любом случае).

**R36.3. Перепись: цена в доке (вопрос).** `census_of_dump` на том же дампе
— 24,9–28,8 с release, 19 771 объект (723 в кучах), 130 отказов. В доке
`objects` нет порядка цены для большого дампа; потребителю (кнопка
«Перепись объектов») это нужно для подсказки.

## R37. Снимок процесса из кусков — папка дампа регионов (RGN-1, 2026-10-13)

VectRE открывает папку дампера (`<процесс>_dump_<дата>/`: `dump_manifest.json`,
`regions_manifest.json`, модули — PE в раскладке памяти,
`region_<BASE16>_<SIZE8>_<PROT>.bin`) одним образом — тем же `Image` дампа,
что минидамп. Пример владельца: `<private-input>`
(32-битный WOW64, 1,2 ГБ, 154 модуля, 3930 регионов). Паспорт формата v2,
который мы попросили у дампера: `<private-input>`.

Что у нас сейчас (шов, `crates/vect-image/src/snapshot/`): манифесты v1/v2
читает VectRE (serde), заголовки модулей — rdex (`PeInspect`,
`mapped_headers`), память — своя реализация `MemoryTrait` над кусками
файлов. `vect-image` без `unsafe`, поэтому без отображения: окна по 256 КиБ
читаются при первом обращении и живут, пока жив образ (куча, не кэш
страниц ОС). Все читатели rdex по памяти (экспорты, импорты, `.pdata`,
`recover_types_from_memory_with`, `data_map_of_memory`,
`FunctionMap::of_mapped_memory_with`) работают над ней без правок. Замер
(release): открытие 1,77 с с холодного диска (0,2–0,4 с с тёплого), при
открытии прочитано 22,6 МиБ (частная память +45 МиБ); скан всех байт —
1,2–8,6 с и +1172 МиБ частной памяти; ключ папки (SHA-256 файлов) — 0,25 с на
тёплом кэше.

**R37.1. Память процесса из кусков (additive).** Дверь в фасаде: список
кусков `{base, len, file, offset, permissions}` → отображённая (mmap)
память `MemoryTrait + Send + Sync`, между кусками `Stretch::Absent`, отказы
кодом: куски пересекаются, кусок за адресным пространством разрядности,
файла нет или он короче. Хорошо бы — та же дверь, что у минидампа: вид
`MinidumpLoader` и папка отвечают одним типом («снимок процесса»), и
потребитель не знает, откуда байты. *Зачем:* память и время скана —
как у минидампа (1146 МиБ в куче против кэша страниц), отказ — словом rdex.
*Проверка:* AdenLand открывается, `stretches` всего образа держит тот же
объём, частные байты процесса после скана не растут на объём папки.

**R37.2. Кучи, перепись и набор модулей без загрузчика минидампа
(additive).** `walk_dump_heaps`, `census_of_dump`, `module_set_with`,
`data_map_of_dump_module` берут `&MinidumpLoader`; у папки его нет, и
VectRE отвечает «у папки куч нет» (`HeapWalk::Unavailable`). Просьба:
двери над снимком из R37.1 плюс то, что знает вызывающий, — PEB (и PEB64
у WOW64), потоки с TEB и стеками (манифест v2 их даёт:
`process.peb`/`peb64`, `threads[]`). *Проверка:* синтетическая папка с
кучей NT в регионе и PEB в манифесте — те же кучи, что у минидампа с теми
же страницами.

**R37.3. Чей формат манифеста (вопрос).** По границе «факты дампа и PE —
rdex» разбор манифеста дампера тоже ваш. Сейчас он у нас
(`snapshot/manifest.rs`, `plan/*.rs`) с кодами находок `RGN0001`…`RGN0029`
(`snapshot/diag.rs`; список — `docs/files.md`, «Папка дампа»). Если rdex
возьмёт формат (`DumpFolder::load(path)` → модули с базой и её источником,
регионы с фактами и подсказками строками, находки кодом), VectRE удалит
свой разбор и оставит только показ. Если нет — оставляем у себя, и R37.1
получает от нас готовый список кусков. Ответ нужен до RGN-2 (код в
регионах читает поля v2 `type`, `allocation_base`).

Замечено на AdenLand (для R37.3 и дампера): у семи модулей файл длиннее
места до следующего модуля — дампер дописал секцию `.idata2` (пересобранный
импорт) за прежним `SizeOfImage` и поднял его в заголовке; VectRE режет
хвост по базе следующего (`RGN0020`). База v1 — `ImageBase` заголовка,
который дампер переписал; ваша заметка о модуле без `DYNAMIC_BASE`,
перемещённом загрузчиком (`PeImage::from_mapped_memory`), для папки v1
верна только если дампер переписал и его.

## R38. После ARCH-AUDIT-3 (54394514) — F22, 2026-10-14 (черновик, отправляет координатор)

VectRE принял `origin/main` 54394514 (ARCH-AUDIT-3a..d, HOSTREAD,
FLAKE-ROOT) без правки подписей: `rdex_parity`, `corpus_gate`,
`signature_gate`, `hostile_gate` прошли без перезаписи; папка AdenLand —
154 модуля, 61 557 экспортов, 37 465 импортов, как до (RGN-1). Новые
ответы разведены по диагностике (`vect_db::module_types_answer`, фраза
`NOT_THIS_MACHINE`, одна фраза об отказе отложенного импорта). Что
нашлось по дороге:

**R38.1. `PE0046` в реестре — только `Note` (малое).** Скан типов пишет
`PE0046` и записью `Degraded` («RVA … is not in the memory … (VTableEnd::NotRead)»,
«the … was not read», «the import directory was refused by
read_pe_imports», «the code scan stopped at …»), а строка реестра
(`diagnostics.rs`, `RTTI_SCAN_SUMMARY`) — `severities: &[Severity::Note]`.
Уровень строки VectRE берёт из реестра (`Refusal::registry_entry`), и
такая строка вышла бы «info». Сейчас у нас запись-заплатка
(`vect_db::diag_groups::NOT_ONLY_NOTES`). Просьба: `[Note, Degraded]` в
строке реестра и тест «каждая пара (код, серьёзность), которую пишет
rdex, есть в строке реестра». Тогда мы снимем заплатку.

**R38.2. `NoLibraryName` отказывает всей директории (вопрос).** Дескриптор
с `Name = 0` (не терминатор) — отказ `PeImportsError::NoLibraryName`, и
модуль теряет все импорты, в том числе прочитанные до него. Загрузчик,
насколько мы знаем, на таком дескрипторе цепочку **кончает**: ReactOS
`LdrpWalkImportDescriptor` идёт `while (ImportEntry->Name &&
ImportEntry->FirstThunk)`, ваш же комментарий у `library_name` говорит,
что `delayhlp.cpp` кончает поиск на нулевом имени. Если хост-оракул
подтвердит, что Windows грузит образ и связывает дескрипторы до нулевого
имени, — просьба: конец цепочки с заметкой (как `PE1xxx` — послабление
загрузчика), а не отказ. Если Windows такой образ не грузит — оставить
отказ и сказать это в HANDOFF. Синтетика у нас:
`vect-db/tests/partial_dump_test.rs`, `an_import_descriptor_without_a_library_name_is_a_refusal_line`
(первый дескриптор `calls-x64-Od.exe` с `Name = 0`: сейчас — ни одного
обычного импорта).

**R38.3. Сборка отложенного импорта по адресу после 3c (вопрос).**
`rebuild_delay_imports_from_memory*` читает директорию обходом
`read_pe_delay_imports_from_memory_typed` и отказывает его отказом
(`DelayDirectory`). VectRE зовёт сборку только когда обход отказал, — значит,
теперь она не помогает никогда: модуль дампа, у которого не захвачена
таблица имён отложенного импорта, а IAT захвачена и уже связана
хелпером, раньше получал слоты по адресу, теперь — ничего. Так задумано
(тогда напишите в HANDOFF, что по-адресу для отказанной директории нет, и
мы перестанем звать сборку), или вернуть путь по IAT для отказанного
обхода? На AdenLand (папка) и на наших дампах отказов отложенного импорта
нет — цена сегодня нулевая; строка у нас уже говорит одной фразой «not
rebuilt by address: the rebuild reads the directory through the same
walk».

**R38.4. Причины конца таблиц в фасаде (малое).** `VTableEnd`,
`TableEnd` и `RttilessVTable` не в `rdex::facts`: поле `ended_by` мы
видим через `TypeInfo`, но назвать тип не можем и сравниваем по `Debug`
(`not_read` в MCP `vtables` — так). Просьба: реэкспорт трёх типов.

| Что | Где у нас |
|---|---|
| `PE0046` `Degraded`, отказ типов | `vect_db::module_types_answer` → `image_diagnostic_groups` (PE), окно «Диагностики» по построенным модулям (дамп), MCP `vtables.diagnostics` |
| `PeExceptionError::UnsupportedMachine`, `PeRttiError::UnsupportedMachine` | строка с `vect_image::NOT_THIS_MACHINE`, уровень Info; у PE32 строки нет |
| `PeImportsRebuildError::DelayDirectory` | одна фраза в строке отложенного импорта модуля дампа |
| `PeImportsError::NoLibraryName`, строже сборка | строка отказа директории (`Display`), Warn, как любой отказ импорта |
| `VTableEnd::NotRead` | MCP `ended_by: not_read`; таблица — префикс (тест) |

## R39. Переоткрытие большого образа — время rdex (CAS-1b, 2026-10-20; отправлено)

После CAS-1 переоткрытие с кэшем анализа на системном DLL с 74 тыс.
функций (mshtml 11.00.26100.8875, SHA-256 `FB55C42F…EB39`) всё ещё стоило
~2–3 с, почти всё — rdex: таблицы указателей открытия PE и карта функций
под именами. Просьба: (а) карту функций, которую можно хранить в нашем
кэше (сериализуемая форма с версией либо стабильный отпечаток входов и
кода); (б) профиль открытия PE.

**Ответ rdex (2026-10-20).** Профиль: 58 % — `pointer_tables_from_parsed_with`
(половина — анализ регистров таблиц переходов на каждой инструкции, 29 % —
частное восстановление RTTI, результат которого отбрасывается), 40 % —
`FunctionMap::of_parsed_with` (69 % — обход целей вызовов: новый декодер и
вставка SipHash на инструкцию). Ленивое открытие отложило бы 22 мс —
отвергнуто. Дизайн в две фазы, принят нами: **A** — быстрая сборка без
смены API и без FACTS (оценка ~1,05 с в один поток, ~0,35 с с `parallel`);
**B** — только если A не уложится в 1 с: `FunctionMap::to_store/from_store`,
заголовок с версией формата, отпечатками производителя, входов и
содержимого, отказ по коду (PE0290+, FACTS 25). Плюс `PRODUCER_DIGEST` —
хеш rdex по всем его path-зависимостям, фичам и rustc (FACTS 25).

**Что сделал VectRE (CAS-1b).** Нашли у себя то, на что указал rdex: эпоха
кэша хешировала семена (таблицы указателей) и потому ждала полного
открытия; отпечаток кода не видел `vendor/undname` и `vendor/cpp_demangle`.
Теперь семена читаются лениво, эпоха — без производных фактов, имена rdex,
штамп индекса функций и отказы читателей семян — продукты кэша; хеш кода
идёт по path-зависимостям rdex. Переоткрытие с кэшем до первого экрана:
mshtml 2,11 → 0,08 с (`cargo xtask measure reopen_measure`). Время rdex без
кэша (наш замер на их границах, тёплый ОС-кэш, машина под нагрузкой):
mshtml `function_map` 0,66–0,98 с, семена 0,78–0,93 с; `parallel` — в
пределах шума (−5…−8 %), у нас выключен до фазы A.

| Что | Где у нас |
|---|---|
| ленивые семена | `vect_image::Image::seed_entries_with`, `pe/seeded.rs` |
| эпоха без производных фактов | `vect_db::cache` (`image_digest`, `vectre-cas-epoch/2`) |
| продукты `rdex_names`, `discovery_facts`, `seed_diagnostics` | `cache/products.rs`, пины в `xtask/cache_digests.txt` |
| хеш кода по path-зависимостям rdex | `crates/vect-db/build.rs` (до `PRODUCER_DIGEST`) |

## R40. Язык ресурсов образа — для строк ANSI (STR-2, 2026-10-20; отправлено)

STR-2 измерил детектор кодовых страниц ANSI (chardetng и правила
правдоподобия): на 24 DLL System32 и клиенте игры — только шум, в master не
вошёл. Честное декодирование ANSI требует языка самого образа. Просьба:
факты ресурсов PE в `rdex::facts` — хотя бы языки ресурсов и `Translation`
из `VS_VERSIONINFO` (язык и кодовая страница), с отказами по коду на
битом дереве ресурсов, как у прочих дверей. Язык → кодовую страницу
считаем мы.

**Ответ rdex (2026-10-20).** Принято; идёт первой частью R31 (читатель
ресурсов пишется один раз), параллельно с реализацией R39.

**R39 после F25 (2026-10-20).** Фаза A опубликована в FACTS 25; фаза B снята по
нашим замерам CAS-1b. Эпоха — `vectre-cas-epoch/3` с
`rdex::facts::PRODUCER_DIGEST`; обход path-зависимостей rdex в
`crates/vect-db/build.rs` удалён.

## R41. Семейство протектора и распаковка — где решается (2026-10-20; отправлено)

Вопрос владельца: где определять, чем защищён образ и как его правильно
распаковать. Граница, принятая rdex: **выявление семейства** (VMProtect,
Themida, UPX, …) по уликам образа и **подсказки по распаковке** —
rdex/remu64 (факты о байтах и эмулятор); **разметка**, выбор пользователя,
слой распакованного образа и девиртуализация — VectRE (стадии PX).

**Ответ rdex.** Принято: выявление семейства — частью остатка R31,
подсказки — вместе с R16. У нас до этого — временные меры, которые уйдут
после R31 + R41: подсветка секций навигатора по именам (`.vmp*`, `.aaz*`,
`UPX*`) и заглушка протектора в CRASH-CLM.

## После FACTS 26–30 — F30, 2026-11-10 (черновик, отправляет координатор)

**Перенято** (ветка `stage-f30`, пин `FACTS_VERSION == 30`):
R40 (`resource_facts_from` — место `VS_VERSIONINFO` в пробе файла),
R19′ (`frame_facts` — признак обработчика у границ `.pdata`; голая `/GS`
больше не «обработчик»), разбор `UNWIND_INFO` (`read_unwind_info_typed` —
строки листинга), R20 (`mapped_sections` — таблицы секций модулей дампа и
папки), повтор R8 (`rebuild_*_from_memory_with`,
`thread_stacks_all_with`), ключ снимка через `key()` (V3 у Memory64),
R42 (сдвиг `PRODUCER_DIGEST` — эпоха кэша сменилась сама). Свои разборы,
которые двери заменили, удалены в той же пачке. R21 (зонд функции) и
`crt_helpers` (R22) — отдельными пачками F30b/F30c.

**Просьбы** (по сверке остатков ручного разбора в VectRE):

1. **R31 — дописать.** Паспорт образа по ограниченному чтению
   (`ByteSource`): `PointerToRawData` у `MappedSection` (или дверь
   RVA → смещение в файле), слоты директорий у `PeInspect`, разобранные
   строки `StringFileInfo` (`FileVersion`, `ProductVersion`,
   `CompanyName`, `FileDescription`, `OriginalFilename`). Снимет наш разбор
   заголовков в окне открытия (`vect-ui/src/sample_probe.rs`) и поиск
   ключей UTF-16 в блоке версии, а также чтение `SizeOfImage` в
   `vect-image/src/snapshot/appendix.rs`.
2. **Раскладка полей объектов RTTI.** На `RttiObject` — поля: смещение,
   ширина, род (u32 / RVA / указатель / имя). Листинг
   (`chunk_build/structs.rs`) и ссылки RVA (`layout_query.rs`) держат
   раскладку MSVC (COL 20/24, CHD, BCD, BCA, TD) у себя.
3. **Место вызова → `SlotRef`.** Разбор `call [reg+N]` и формы CFG
   (`mov reg,[reg+N]` перед диспетчером guard) по адресу; у нас —
   `vect-db/src/class_query.rs` (`virtual_slot`).
4. **Невозвратность.** Таблица невозвратных импортов/экспортов (у нас
   `NORETURN_IMPORTS` в `vect-analysis/src/noreturn.rs`) и `CrtHelperKind`
   для `_SEH_prolog4` / `_EH_prolog*` (R22b).
5. **Реэкспорт в фасад** `Anomaly`, `RichHeader`, `ClrHeader`,
   `SecurityFeatures`, `TlsDirectory` — ответы методов `PeInspect` /
   `PeImage` нельзя разобрать через `rdex::facts`.
6. **`.pdata` с адресом записи и длина `UNWIND_INFO`.** RVA самой записи
   `RUNTIME_FUNCTION` и полная длина `UNWIND_INFO` (заголовок, слоты,
   хвост) — листинг и раскладка перестанут искать `.pdata` по имени
   секции и считать 12·i.
7. **x86-поиск (FACTS 30).** Ждём набор 3 по clang-cl `/INCREMENTAL`;
   до него — как в HANDOFF «FACTS 30 status».
8. **`mapped_data_directory` в фасад.** Директория модуля дампа по слоту
   заголовка — у нас `Image::exception_directory_at` читает 8 байт слота по
   `mapped_headers(..).directory_slot_rva(3)` сам.
9. **R22 · слепой проход не предлагает `_alloca_probe_16`/`_8`
   (F30c, 2026-11-10).** На `corpus/build/frames-x86-{Od,O1,O2}.exe`
   (MSVC 19.x, `/MD`) без символов `crt_helpers` находит и сертифицирует
   `_chkstk`/`_alloca_probe` (якорь `mov eax, N; call`), но выравнивающую
   пробу (`push ecx; lea ecx,[esp+8]; sub ecx,eax; and ecx,0Fh; add eax,ecx;
   sbb ecx,ecx; or eax,ecx; pop ecx; jmp _alloca_probe`) не предлагает даже
   кандидатом. С PDB она — `AllocaProbeAligned { align: 16 }`, `Observed`.
   Вызов её у `_alloca` переменного размера (`mov eax, edi; call
   _alloca_probe_16`) — якорь, которого нет в `AnchorShape`; либо
   переходник «выровнять `eax` и `jmp` в сертифицированную пробу» как
   форма тела. Без неё вызов в образе без PDB остаётся обычным, и SP за
   ним — «не знаем» (у нас это честно, но кадр теряется раньше, чем
   нужно).
10. **R21 · процесс для PE-файла в фасаде (2026-11-10).** `ProbeEnvironment::new`
    берёт `&dyn ProcessTrait`; через `rdex::facts` его даёт только
    `MinidumpLoader` (дампы). Для файла HANDOFF §1.3 предлагает
    `PeProcess::open(path)`, но `PeProcess` вне фасада, а наша ограда
    (`vect-image/tests/rdex_facade_only.rs`) пути мимо фасада не пускает.
    Свой `ProcessTrait` для PE — копия `PeProcess` (TEB, PEB, куки /GS,
    права страниц по `Characteristics`), то есть дубль, которого мы
    избегаем. Просим `PeProcess` (`open`, из байтов, `image()`) в фасад —
    тогда ворота `summary_oracle` переходят с голого `remu64::Engine` на
    `probe_function` с импортами (покрытие оракула сейчас 27 %: без
    загрузчика прогон кончается на первом вызове API), а CS берёт R21
    оракулом сводок.
11. **R22b · эффект SP у `__EH_prolog3` / `__SEH_prolog4` (purge-infer,
    2026-11-10).** Оракул вывода снятий (`vect-db/tests/purge_infer_gate.rs`)
    показал: на SysWOW64 и Engine.dll тысячи вызовов идут в помощники,
    которые строят кадр *вызывающего* (`push eax; push fs:[0]; lea
    eax,[esp+0Ch]; sub esp,[esp+0Ch]; …; ret` — shell32 `0x10184f8d`, 2483
    вызова; mshtml `0x107d5f16`, `0x107d5f8b`; gdi32full `0x1006075c`).
    Мы теперь честно называем такую функцию `StackEffect::Reshapes`
    (пишет SP из памяти) и после вызова считаем SP неизвестным — кадр
    вызывающего теряется целиком. Просим `CrtHelperKind` для семейства
    (`_EH_prolog3`, `_EH_prolog3_catch`, `_EH_prolog3_GS`,
    `_EH_prolog3_catch_GS`, `__SEH_prolog4`, `__SEH_prolog4_GS`) с
    контрактом эффекта: размер кадра — из `eax` (`_EH_prolog3`) или из
    второго аргумента на стеке (`__SEH_prolog4`), `ebp` — на сохранённый
    `ebp` вызывающего, сколько слотов положено ниже. Тогда, как у
    `AllocaProbe`, сдвиг встанет в Low перед вызовом, и SP вызывающего
    известен до `ret`. Тот же ответ закроет обратный помощник
    (`_EH_epilog3`, `__SEH_epilog4`: `mov esp, ebp`-подобный возврат).
12. **Имена импортов в дампе (purge-infer, 2026-11-10).** У
    `Engine.dll` AdenLand ни одна ячейка IAT не названа (`imports` пуст),
    и `TerminateProcess(GetCurrentProcess())` обработчика `/GS`
    (`call [3C0F588h]`) не узнать — это единственный неверный «доказанный»
    результат оракула на 587 тыс. вызовов. Связано с R21/п. 10: имена
    ячеек по экспортам соседних модулей того же дампа.

## После FACTS 40 — чтение имён экспортов (2026-12-05, запрос к rdex)

При синхронизации с `6d7a0c81` проверка `rdex_facade_only` нашла в
`vect-image/src/snapshot/neighbour_names.rs` обращения из коммита VectRE
`c8da027f` к `mapped_data_directory`, `MAX_EXPORT_ENTRIES` и
`MAX_EXPORT_NAME_LENGTH`. Все три есть в корне rdex, но отсутствуют в
`rdex::facts`. Просим добавить их в версионируемый фасад (либо дать
через него ограниченное чтение экспортов с исходными байтами имён).
`PeExportsError` в фасаде уже есть. Потребитель должен сохранить читаемые
имена и алиасы при одном имени не в UTF-8, не ослабляя ограничений
на число и длину имён. Проверки: `rdex_facade_only` и тесты соседей
в `vect-image/tests/snapshot_test/neighbours.rs`.

**Ответ rdex (FACTS 41, `a393e114`).** Все три символа добавлены в
`rdex::facts`. VectRE использует их через фасад, не меняя чтение имён
и его ограничения.
