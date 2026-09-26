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

## Ревью ветки перед merge (2026-09-26) — раунд исправлений RV

Ревью только на чтение (4 агента, топ-находки перепроверены в коде): критичных
нет, 29 находок. Правило владельца — чинить до merge, не копить долг. Пачки
строго по одному агенту, в этом порядке (сначала честность проверок, чтобы
остальные пачки проверялись по-настоящему):

- **RV-A — проверки и гейты.** (1) xtask-списки `--test` собраны руками: вне
  `check`/`gates` — `data_refs_test`, `facts_query_test`, `noreturn_test`,
  `out_of_ssa_regress`, `search_logic_test`, `rdex_cancel_test` (+ измерительные
  `function_map_parity`, `out_of_ssa_metrics`) → тест-ограда «каждый файл
  `tests/` в каком-то списке». (17) гейты молча «skipped» без входов → PASS;
  `VECTRE_GATES_STRICT=1` из xtask → panic. (27) тайминговые тесты
  (`worker.rs` shutdown 300/750 мс, `slots.rs` background 2 с). (28) устаревшие
  комментарии: facts 10–11 «не опубликованы», `GAP_FILE` в `rdex_facade_only.rs`,
  док `slots.rs` про «доли секунды».
  **Сделано (2026-09-26):** `3248b51` (базовый `check` был красным:
  `tasks_test` TTL-тест падал и в одиночку — первый шаг обхода 3–4,5 с при
  отсечке 4,5 с; TTL теперь замеряется), `8bc3c46` (шесть файлов в
  `tests-db`, все зелёные; `MEASURE` + `cargo xtask measure`; тест xtask
  «каждый таргет в списке / каждый элемент списка существует»), `65340bc`
  (`vect_image::test_input::{missing, present}`, xtask ставит
  `VECTRE_GATES_STRICT=1` для check/gates/measure; все пропуски «нет входа»
  в `crates/*/tests` и тестах `vect-ui` через него, плюс тихие
  `calls_test` и пустой `corpus_pairs()`), `e292aef` (worker/slots по
  сигналам; док `Slots::get`), `48493b1` (facts 10–11 опубликованы —
  `da122f5` предок `refs/facts/published` = 793b9b1; `GAP_FILE` удалён).
  `cargo xtask check` строгий: зелёный, 13,7 мин (до: 8,5 мин и FAIL
  tests-mcp). Ворота строго, по одному: oracle3, structure, high, signature,
  memory, incremental, ssa_census, mirror — PASS. Не тронуто: прочие
  тайминговые границы обычного набора (`cfg_recovery.rs` отмена < 50 мс,
  `event_loop.rs` выход < 2 с, `workspace_test` < 2 с, `tasks_test`
  отмена ≤ 500 мс).
- **RV-B — дампы и враждебный ввод.** (2) `queries.rs:108` `checked_sub(image.base())`
  теряет `.pdata`-семена модулей ниже первого; (3) `data_query.rs:57` `in_image`
  O(инструкций × секций); (11) `layout_query.rs:117` `next_multiple_of`
  переполнение; (12) `pe.rs:609` `listing_sections` квадратичен по секциям;
  (20) `minidump.rs:396` `module_at` при вложенных модулях; (21)
  `layout_query.rs:303` `at + o` без checked; (22) линейные `module_base_of`,
  `pointer_relocations`; (23) обрезка нулевой заливки только в проходе 1
  `cfg_recovery.rs:252`.
  **Сделано (2026-09-26):** все восемь находок подтвердились в коде.
  `5f2fbf3` (20: `ModuleIndex` — цепочка «ближайший ниже модуль, содержащий
  базу», `Image::module_at`), `b9c4129` (22: `module_base_of` через
  `module_at`; фильтр кода релокаций — слитые диапазоны + `partition_point`),
  `880aca1` (12: таблица секций модуля — непересекающиеся куски, кусок
  региона двоичным поиском; тест против прежнего линейного и 65535 секций),
  `0d029b3` (2: RVA записи `.pdata` — от базы её модуля, неразмещаемая
  запись сеется как объявлена; копия `pdata_start` → фасад
  `rdex::facts::pdata_start` (R15); `discovery-facts/2`; тест — дамп с
  модулем ниже первого), `c67578a` (3: `in_image` → `section_at`),
  `bbcab32` (23: проход 2 режет блок на нулевой заливке по отметке прохода
  1; тест падает без правки), `8158320` (11, 21: `checked_next_multiple_of`,
  поля RTTI через `checked_add`; тест-дамп с регионом данных у `u64::MAX`
  падал «attempt to add with overflow»; фикстура `minidump_with_info`),
  `6ec8e48` (29: `unwind_infos` из таблицы rdex — `FunctionBounds::unwind_info`;
  корпус — тот же ответ, у модулей дампа метки появились), `3f27228`
  (29: R15/R17 закрыты фасадом 10 — `pointer_sites` ещё копия, переход
  отдельным шагом; новые R19 `read_unwind_info`/`HandlerKind` для
  `has_handler`, R20 таблица секций модуля в памяти без копии образа —
  `module_section_spans` не drop-in). Корпус: recall и «найдено сверх PDB»
  по каждому бинарю — те же, что на `c2df29e` (`--nocapture`, diff пуст).
  Ворота строго: corpus, incremental, memory — PASS. `cargo xtask check`:
  fmt, clippy, tests, tests-db, tests-mcp PASS; tests-cli FAIL — не
  собирается `../useful-lib/prof-core` (незакоммиченная работа в
  `useful-lib`: `crate::callstack` не найден), не наш код; deny WARN
  (wildcard path-deps useful-lib, как раньше). Fuzz-цели `vect-image`
  (`image_open`, `minidump_open`) зовут только аксессоры `Image`, ни
  `listing_sections`/`pointer_relocations`, ни запросы `vect-db` — эти
  находки они поймать не могли. Диск: `target/debug/incremental` (17 ГБ)
  удалён при нехватке места.
- **RV-C — воркер и отмена.** (5) вытеснение L2 после каждого задания → обмотка
  `u8`-счётчика salsa каждые 256 → новая ревизия и глубокая проверка; помечать
  L2 только если L2-запросы реально шли / ограничить частоту; (6) паника в
  `try_evict_l2` оставляет слот «away» навсегда → drop-guard с `give_back`;
  (7) `noreturn.rs:251` `&|| false` — не отменяется (62 с на 310k), разматывать
  `Cancelled`, не мемоизировать `default()`; (19) задания с epoch 0 без
  `catch_cancelled`.
  **Сделано (2026-09-26):** все четыре подтвердились. `7f36600` (5, 6:
  корень (5) — меняющиеся входы (страницы, `user_seeds`) были `LOW`, а
  ревизия от обмотки счётчика поднимает только `LOW`; теперь они `MEDIUM`
  (`vect_db::CHANGING`) — после 300 вытеснений проверено 9 мемо против
  5 737 у настоящей записи; L2 назревает по исполнению (`l2_pending`,
  счётчик в телах 8 L2-запросов), `mark_due` удалён; сверх находки —
  заголовок функции в чанке читал L2 `frame`, и чанк с заголовками больше
  рабочего набора (первый чанк `calls-x64-Od`: 72 > 64) вытеснял и
  пересчитывал кадры на каждом показе → L1 `frame_facts`; (6) `AwayGuard`
  возвращает слот при любой панике, в т.ч. остальные вынутые, вытеснение
  слота после паники выключено; сверх — `Slots::insert` будит ждущих слот
  младшей эпохи). combase, 600 чанков по посчитанным: до — медиана 10 мс,
  выбросы 175/108 мс на ревизиях, 600 вытеснений; после — при вытеснении
  после каждого чанка максимум 36 мс без выбросов, по новому правилу 0
  вытеснений. `e1b4f14` (7: `summarize_until`/`solve_noreturn_until`,
  `noreturn_functions` опрашивает пробу базы и раскручивается
  `Cancelled`; сверх — `cfg` и `vir_low` опрашивают пробу на входе, спуск
  `cfg` — тоже (второй `&|| false`, `recover_cfg_with` в `cfg`):
  образные циклы по CFG останавливаются на следующей функции; combase,
  флаг на четверти прохода: до — не отменялось, +172 мс до полного ответа;
  после — 0,9 мс). `d080626` (19). Ворота строго: memory, incremental,
  corpus (вывод `--nocapture` совпал с `4126898` построчно), mirror — PASS.
  `cargo xtask check` строгий: fmt, clippy, tests, tests-db, tests-lift,
  tests-mcp, tests-cli PASS; deny WARN (wildcard path-deps useful-lib).
  `Cargo.lock` в рабочем дереве изменён сборкой соседних `useful-lib`/
  `egui-custom-mods` (их незакоммиченная работа) — не закоммичен.
- ☑ **RV-D — файл проекта и MCP.** (4) писатель проекта морит MCP голодом после
  `HOLD_MAX`; (13) тихая миграция v3→v4 даже при просмотре хаба; (14) перенос
  образца между проектами теряет аннотации; (15) `function_index` хэширует
  образ под блокировкой redb; (16) штамп индекса берётся при сохранении, не при
  анализе; (18) MCP разбирает образ под блокировкой проекта; (25) битый реестр
  свободных образцов стирается при следующем сохранении; (26) штамп эха
  писателя после drop `Project`.
  **Сделано (2026-09-26):** все восемь подтвердились в коде. `a9dee79`
  (vect-project: `open_read` — общий замок, ни байта записи, схема 1–3
  читается как есть, сироты скрыты; `open` на запись копирует файл старой
  схемы байт в байт в `<файл>.v<N>.bak` под общим замком и только потом
  мигрирует; `meta.revision` +1 в каждой записи; `prepare_image` /
  `add_prepared`; индекс — кандидат → `check_file` без замка →
  подтверждение; штамп v2 из `IndexSource` момента анализа, штампы v1
  (время сохранения) устарели; сдвиг размера/mtime решает хеш только при
  проверенных байтах анализа; `export_image`/`import_image`; заявка
  `WaitNotice` + `open_patiently`), `670af85` (4: писатель обрывает пачку
  и не открывает файл, пока свежа чужая заявка, ≤ 2 с; 26: ревизия
  читается, пока файл наш, отпечаток после закрытия — только если
  ревизия та же и отпечаток не сдвинулся; `Session::read`), `55ecc9f`
  (16: `IndexSource` снимается до чтения образа и едет в
  `PersistFunctionIndex`; 15: индекс в три шага, `AddImage` на пуле;
  13: открытие проекта, хаб, reload — только чтение; 14: `Job::MoveImage`
  — экспорт, импорт одной транзакцией, затем удаление; сверх — хеш
  проверки контрольной суммы, id scratch-вкладки и баннер — потоком, не
  чтением дампа в память), `d41af01` (25: битый реестр → `.corrupt-<время>`
  и строка хаба; нечитаемый не перезаписывается), `f3cf16d` (MCP: заявка
  вместо 8 повторов, чтения только на чтение, хеш образа вне замка, 18:
  запись → отпустить → база → вторая короткая запись; docs/mcp.md),
  `c503665` (сверх: те же классы в CLI — чтения только на чтение, хеш и
  разбор вне замка). Замер (4), очередь писателя под нагрузкой (16
  заданий), 20 записей «MCP»: прежние повторы — 5–19/20, самая долгая
  1,4–3,1 с; с заявкой — 20/20, самая долгая 40–275 мс (`cargo test -p
  vect-ui --lib measure_foreign_writes -- --ignored --nocapture`).
  Формат `.vectre`: схема та же (4), добавлены ключ `meta.revision` и
  версия штампа индекса (`v: 2`) — старые сборки их не читают и не
  ломаются; сохранённые индексы до RV-D пересчитаются один раз.
  `a9dee79`–`670af85` по отдельности vect-ui не собирают (подпись
  `set_function_index`), серия собирается с `55ecc9f`.
  Проверки: `cargo test -p vect-project/-p vect-ui/-p vect-mcp/-p vect-cli`
  зелёные, clippy `--workspace --all-targets -D warnings` и
  `cargo fmt --check` чистые; ворота строго, по одному: mirror_test,
  incremental_gate, memory_gate — PASS. `cargo xtask check`: fmt, clippy,
  tests-db, tests-lift PASS; tests, tests-mcp, tests-cli FAIL — диск D:
  кончился посреди сборки (LNK1318/LNK1140 «ошибка PDB», 340 МБ
  свободно), те же наборы до этого прошли по отдельности; deny WARN
  (wildcard path-deps useful-lib). Повторить `cargo xtask check` после
  освобождения диска.
- **RV-E — декомпилятор, устойчивость.** (9) `out_of_ssa.rs:593` `place()`
  экспоненциален на лестнице ромбов; (10) битсеты живости без предела размера.
  **Код сделан, ворота ждут `useful-lib` (2026-09-26):** обе находки
  подтвердились. `17aee83` (9: `place` помнит поднятые пары (блок,
  аргумент) в плане — отсечки пути/глубины 64 проверяются раньше, поэтому
  ответ тот же; аргументы φ и `phi_blocks` — по картам; тесты: лестница из
  40 ромбов мгновенно и с тем планом, что дал бы прежний обход, 3000
  случайных малых DAG совпадают с прежним обходом по всем путям),
  `6f77190` (10: `OutOfSsaLimits::liveness_bits` = 2^28 бит; выше —
  копии как вставлены, без слияния/DCE/проверки чтений,
  `stats.liveness_skipped` + `BudgetExhausted`; модель C совпадает с SSA на
  swap/lost copy/3-цикл/сумма при пределе 0; на пределе и ниже — ответ как
  по умолчанию), `1fd31f3` (сверх находок, тот же ответ: предшественники
  без квадратичного `contains` — слияние на 60 000 рёбер 51 с → 1,5 с в
  debug; имена входов без значения — множеством; после слияния классы
  указывают прямо на корень — цепочка копий давала дерево в длину цепочки
  под `find_ro`; `c_semantics` ищет блок по карте), `fce1128` (сверх
  находок: достигающие определения модели слота — блоки × определения
  памяти и квадратичный поиск повтора; объединение через множество, предел
  `reaching_defs` = 2^22 записей, выше — φ модели слота не переведены,
  `stats.slot_model_skipped` + `BudgetExhausted`). Рекурсия в
  `out_of_ssa.rs` — только `place` (глубина ≤ 64). Не тронуто:
  `same_value_twins` клонирует списки двойников (O(k²) при k копиях из
  одного источника в блоке — k ограничено числом φ/копий High блока);
  пропуск слияния по `INTERFERENCE_WORK` по-прежнему без диагностики (так
  было; добавить — сдвинет `done=false` корпуса). `cargo test -p
  vect-decomp`, clippy, fmt — зелёные.
  **Проверка ждёт сборки `../useful-lib/prof-core`** (vect-db не
  собирается): `out_of_ssa_regress`, `out_of_ssa_gate` (O4-lite; счётчики
  `coalescing_skipped`/диагностик не должны сдвинуться — пределы корпус
  не должен задевать), `structure_gate`, `high_gate`, `oracle_mode64` /
  oracle3, `out_of_ssa_metrics` (`done=false` как на `cf7c407`), затем
  `cargo xtask check`.

После merge, в трек DQ: (8) `BranchInd` → `Stmt::Return` в out-of-SSA
(`high.rs:989`, `out_of_ssa.rs:703`) — вероятно часть роста `done=false`;
(24) у обречённых подграфов нет постдоминаторов (`structure_build.rs` ~2413) —
рост `goto`. Граница rdex (29): `relocs::pointer_sites` (R17; переход — RV-F2, `c10d663`),
`directories::has_handler`, `queries::pdata_start`, `pe::module_section_spans`,
`layout_query::unwind_infos` — последние два перевести на
`function_bounds_slice()`/`dirs.pdata` сразу (в RV-B), остальные — запросы.

Не покрыто ревью: большая часть `app.rs`, покадровые пути UI (`listing_pane`,
`chunk_build`, `line_build`, `navmap`, `graph`, `search_window`),
`project_hub/mod.rs`, деобфускатор, LIFT perf, fuzz-цели, MCP вне проекта.

## Хвосты — чинятся в этом же раунде, до merge (владелец, 2026-09-26)

Правило владельца: выявленное не оставляем — «сразу качественно». Всё, что
агенты RV-A/B/E и прошлые стадии пометили «оставлено», разобрано так:

**RV-F — хвосты проверок и устойчивости (наша сторона):**
- ☑ (RV-F1, `c637502`) Оставшиеся тайминговые границы: `cfg_recovery.rs:481` (отмена < 50 мс),
  `event_loop.rs:926` (выход < 2 с), `workspace_test.rs:62` (< 2 с),
  `tasks_test.rs:67` (отмена за 500 мс) — синхронизация сигналами, границы
  только там, где они и есть смысл теста, с запасом.
- ☑ (RV-F1, `ed2809b`) Пропуски «по содержимому» (нет таблицы точек возобновления, секция кода
  короче страницы): тест, который ничего не проверил, — не зелёный; выбрать
  вход, где это есть, или падать под `VECTRE_GATES_STRICT`.
- ☑ (RV-F2, `c10d663`) `relocs::pointer_sites` → фасад rdex (R17.1): свести расхождения (что rdex
  принимает, а мы отвергаем) к одному поведению; локальную копию удалить.
- ☑ (RV-F2, `99be2a3`) Fuzz: цели `image_open`/`minidump_open` не доходят до `listing_sections`,
  `pointer_relocations`, запросов `vect-db` — добавить цели на эти пути
  (включая генератор множества регионов, BD-9).
- ☑ (RV-F2, `2a12eca`, `a9caad0`) TTL-тест `tasks_test` (третий флейк: калибровка по первому
  шагу, обход kernel32 под нагрузкой успевал до TTL) и прочие «откалибруй и
  надейся» в тестах MCP — детерминированно.
- `out_of_ssa`: `same_value_twins` O(k²) → линейно; пропуск склейки по
  `INTERFERENCE_WORK` без диагностики → честная диагностика (рост
  `done=false` — правда, а не регрессия; числа до/после в отчёт).
- Ворота `ssa_census` на kernel32: 10–15 расхождений Low/SSA («память … SSA
  не записано», «ran out of fuel»), подозрение `0f7d154` — найти корень,
  исправить.
- PR-6: CPU-замер заданий пула (время потоков `vect-ui-worker-*`) вместо
  темпа `App`; PR-1 безголовый путь: тест кликов с `prof-alloc` глобальным
  аллокатором + запись `.prof`.

- ☑ (RV-F1, `3461f49`) Диск: `target/debug` дорастает до 50–70 ГБ за полдня (инкрементальный кэш
  27 ГБ за 6 ч, `deps` с устаревшими хэшами), D: трижды за 26.09 упирался в 0 и
  ронял сборки (LNK1201/1318/1140). `cargo xtask check|gates|measure` перед
  стартом проверяют свободное место: ниже порога — чистят свой
  `target/*/incremental` и устаревшие артефакты `deps` (не трогая соседние
  репозитории), ниже жёсткого минимума — отказ с понятным сообщением; тест.
- ☑ (RV-F1, `ee4bd80`) `SampleProbe::probe` (`sample_probe.rs:65`) читает весь файл образа в
  память ради заголовка (найдено в RV-D) → чтение только нужных байт;
  загрузка образа целиком — это BD-3 (mmap), не здесь.

**Сделано RV-F1 (2026-09-26)** — диск, тайминги, пропуски, проба:
- `3461f49` страж диска (`xtask/src/disk.rs`): перед каждым шагом
  `check`/`gates`/`measure` — свободное место тома `target`
  (`GetDiskFreeSpaceExW`); ниже `VECTRE_DISK_SOFT_GB` (25) — весь
  `target/*/incremental`, затем вытесненные юниты `deps` (не новейший хэш
  того же крейта и вида) от старых, пока не выше порога; профиль, чью
  блокировку сборки держит другой `cargo`, не трогается; чужой
  `CARGO_TARGET_DIR` не чистится; ниже `VECTRE_DISK_HARD_GB` (8) — отказ с
  томом и раскладкой `target`. `CARGO_INCREMENTAL=0` не ставится: ворота —
  release (там инкрементальности нет, `target/release/incremental` = 0 Б),
  а в debug флаг входит в отпечаток профиля — переход `xtask check` ↔
  `cargo test` пересобирал бы воркспейс. На D: страж освободил 22,1 ГБ
  (5,4 → 25,1 ГБ; incremental был 9,9 ГБ), при пробном пороге 45 ГБ —
  33 → 43 ГБ (release 12 → 6,9 ГБ).
- `c637502` тайминги → сигналы: `cfg_recovery` (после отмены ни байта,
  память — другому потоку), выход UI (`App::shutdown` → пул встал сам;
  сплэш — `end_splash_hold`), UNC до `canonicalize` (`local_file_key` с
  подставным `canon`), задачи MCP (`ImageSlot::live_snapshots` + патч до
  обхода: остановленный обход исполнил `cfg` не всех функций — 120/0/1085
  из 2631 на kernel32), «30 мс на старт читателей» в `workspace_test` и
  `concurrency_test`.
- `ed2809b` пропуски: `hardening_test` (граница страницы в любой
  исполняемой секции), `facts_query_test` (ни одного образа с таблицей —
  `test_input::missing`), `assert_no_unused_c_locals`, `agree_on_eight` ×4;
  тихие пропуски входа в модульных тестах `src` (vect-image, vect-db,
  vect-mcp, vect-ui — `chunk_build`/`sample_probe` молчали вовсе).
- `ee4bd80` проба: 4 байта магии, дамп — по пути как было, PE — заголовки
  до конца таблицы секций + блок `RT_VERSION` через каталог ресурсов;
  секции равны прежним (`Image::open`) на 6 образах, файл с оверлеем 8 ГиБ —
  ≤ 64 КиБ чтения. Попутно: строки версии прежним поиском по всему файлу
  на kernel32/shell32 были мусором («\SystemRoot\», «InternalName»).
  Остаётся (BD-3): проба дампа открывает его целиком (`open_job_image`, mmap
  rdex, без копии) — затем то же делает `LoadFunctions`.
- Проверка (строго): `cargo xtask check` — fmt, clippy, tests, tests-db,
  tests-lift PASS; tests-mcp FAIL не по коду — `stdio_test` пересобирал
  `vectre` посреди шага и упал на «os error 112» (D: в 0: соседние `target/`
  egui-custom-mods 56 ГБ, useful-lib 47 ГБ, …); страж по ходу прогона
  освободил 2,5 + 10,4 + 6,9 + 8,0 ГБ своих и остановил прогон перед
  tests-cli на 8,0 ГБ (жёсткий минимум). `tasks_test`, `workspace_test`,
  `concurrency_test`, lib vect-mcp зелёные по отдельности до этого;
  `cargo xtask gates memory_gate` — страж отказал до шага (3,9 ГБ свободно).
  Повторить `check` (tests-mcp, tests-cli, deny) и `gates memory_gate`,
  когда на D: будет место.

**Сделано RV-F2 (2026-09-26)** — тесты без часов, релокации через rdex, fuzz:
- `a9caad0` `vect_db::write_pending` (флаг записи на снимке, без раскрутки);
  `snapshot_test::a_patch_cancels_a_snapshot…` — без «50 мс на вход в
  запрос» и без «оба исхода законны»: отмена обязательна.
- `2a12eca` фича `test-hooks` у `vect-mcp` (включает только dev-зависимость
  пакета на себя; в `vectre-mcp` ни поля, ни ветки): `WalkGate` в ходе
  переписи (держит обход после N функций, помнит, докуда дошёл) и
  `ImageSlot::hold_next_read` (`ReadHold`: первое чтение ждёт со снимком,
  пока патч не поднимет флаг записи). TTL-тест: обход стоит на 200-й
  функции, TTL `rmcp` проверяется лениво (только `tasks/get|cancel` и
  создание) — задача к TTL заведомо `working`; `failed` + «TTL», снимок ещё
  держится, отпуск → обход встал ровно на засове (285/2631 `cfg`), снимок
  отпущен, ход после падения не пишется. 5 прогонов подряд и 5 под нагрузкой
  (4 копии `tasks_test` + `cargo test` vect-db) — зелёные, счёт работы
  одинаков (285); без `DropGuard` тест падает. Тем же засовом — отмена
  задачи и токен остановки. `concurrency_test::a_patch_during_reads…`:
  проверка `landed < elapsed` была истинна всегда (одни часы, второе
  снято позже) — теперь патч доказуемо ложится под удержанное чтение и
  отменяет его. Молот `workspace_test` — до 16 ответов и 16 патчей, не
  «2 секунды»; пределы 60 с → страховка 300 с. Остаётся мерой по смыслу:
  `eight_readers_share_one_cache` (параллельно ≤ 0,75× подряд — это и есть
  проверяемое свойство).
- `c10d663` `pointer_sites` — через `rdex::facts::relocation_blocks_of_typed`,
  копия обхода удалена. Оба обхода — правило загрузчика; на 1929 входах
  (корпус, 150 DLL System32 + 60 SysWOW64, 1024 + 611 входов fuzz-корпусов)
  слоты и число отказов те же, меняется текст отказа. Просьбы к rdex нет.
  Строже прежнего (наше): запись за `HIGHADJ` — слагаемое, не слот; слот
  вне `SizeOfImage` модуля отброшен и назван. `corpus_gate --nocapture` —
  вывод тот же, что до перехода.
- `99be2a3` fuzz (cargo-fuzz + ASan на этом хосте работают): `image_layout`,
  `dump_layout` (генератор до 20 000 регионов, BD-9), `db_queries`; сверки
  инвариантов (`module_at` против линейного поиска и др.); `xtask fuzz` —
  пять целей, `-timeout=20`, `-rss_limit_mb=4096`. По 10 мин (несколько
  прогонов) — ни падения, ни утечки, ни OOM; «медленные» входы
  `db_queries` (10 с при трёх фаззерах) — мутанты `lua-x64-O2.exe`, в
  одиночку 2,3–3,2 с, как и само семя. `never_panics` (stable) зовёт
  листинговые пути на каждом мутанте.
- `9f1d171` попутно: `xtask check` упал на
  `project_hub::tests::dnd_ui::a_project_sample_dropped_on_the_free_list_is_detached`
  (две рамки цели) — egui-custom-mods `07a7205` (ответ на нашу заявку DnD)
  теперь сам подсвечивает пустое место под строками. Хаб: вето
  `accepts_drop_empty` (свободные — `free_takes`, дерево — нет), своя рамка
  списка убрана; тест на свободный → пустое место свободных («нельзя»).
  Не подключено из того же ответа: `TreeNode::key` («своё» после пересборки
  посреди drag) и `drag_label` виджета вместо своей подписи — в RV-H/UI.
- Проверка: `clippy --workspace --all-targets -D warnings` чисто; ворота
  по одному, release — `corpus_gate`, `incremental_gate`, `mirror_test`
  PASS; `cargo xtask check` — fmt, clippy, tests, tests-db, tests-lift,
  tests-mcp, tests-cli, deny — все PASS.

**RV-G — корректность декомпилятора (находки ревью 8, 24):**
- (8) `BranchInd` → `Stmt::Return` (`high.rs:989`) и out-of-SSA считает такой
  блок возвратом (`out_of_ssa.rs:703`): ложные `ret = rax` и `done=false` на
  switch — отдельная форма для косвенного перехода.
- (24) у обречённых подграфов (перед `abort()`) нет постдоминаторов
  (`structure_build.rs` ~2413) → лишние `goto`.
- Ворота: `structure_gate`, `high_gate`, `out_of_ssa_gate`, oracle3; числа
  `done=false`/`goto` до/после.

**RV-H — второй проход ревью** по непокрытому: `app.rs`, покадровые пути UI
(`listing_pane`, `chunk_build`, `line_build`, `navmap`, `graph`,
`search_window`), `project_hub/mod.rs`, деобфускатор, LIFT perf, MCP вне
проекта → найденное чинится тем же порядком.

**Ждут другие репозитории (запросы поданы, наша сторона готова):** rdex R19
(`read_unwind_info`/вид обработчика), R20 (секции модуля из памяти дампа),
отменяемые `rebuild_imports_from_memory*`/`thread_stacks_all`;
egui-custom-mods — DnD в пустое место и сброс строки при перестроении,
PR-3 (калибровка 200 мс), PR-4 (отцепить синк), PR-5 (английские строки);
useful-lib — `publish = false` (cargo-deny).

**Отдельные стадии (в очереди, не хвосты):** BD-11b (+BD-11d) вместе с DQ-10,
BD-11c + PR-2 (MCP), P7.4 вместе с P7.3, DB-3/DEC-9/ENG-9 (архитектура M2–M7),
BD-1…BD-9, DQ-3/4/5 и P1.

Порядок: RV-C → RV-D → RV-F → RV-G → RV-H → гейты по одному → ручная
проверка UI владельцем → merge.
