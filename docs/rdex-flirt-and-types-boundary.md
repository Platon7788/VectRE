# FLIRT + type propagation: разделение rdex ↔ VectRE (2026-09-22)

Согласовано с агентом remu64 в переписке 2026-09-22 после аудита autoanalyze
и обсуждения того, что нам мешает достичь IDA-parity по именам функций и по
типам локальных переменных. Фиксируется здесь, чтобы при возврате к теме
не переоткрывать вопрос «а не должен ли VectRE делать это сам».

## Одна фраза

> **rdex отвечает: «что это за байты и чем это доказано».
> VectRE отвечает: «что из этого следует для всей программы».**

Всё остальное — следствие.

## FLIRT-сопоставление — сторона **rdex**

Обоснование remu64-агента (полностью принято):

1. **Инфраструктура именования уже там.** У rdex есть `PeExports/Imports`,
   `TypeStore` (PDB), mangled-имена, `PeSymbolizer`. FLIRT-имя технически —
   ещё один источник в том же слое. Дублировать логику слияния и разрешения
   конфликтов на нашей стороне бессмысленно.
2. **У них есть чем это проверять.** FLIRT без оракула — суеверие. Оракул:
   собрать фикстуру со статической линковкой CRT/vcruntime, спрятать
   отладочные символы, сопоставить, вернуть символы и сверить. Только у
   remu64 есть корпус компиляций и инфраструктура таких тестов.
3. **Уже в их плане как первый кандидат.** Идея у них согласована и они
   видят её своей работой, не «подождём когда VectRE сделает».

Что остаётся VectRE (сформулировано ими же):
- **Подключение** — какие наборы сигнатур (`vc7-14.sig`, `msvcrt.sig`,
  `mfc.sig`, …) грузить, конфиг проекта.
- **Показ** — колонка Functions с иконкой источника имени, tooltip с
  библиотекой и подсказкой «неточное совпадение».
- **Ручной override** — наш `apply_rename` уже перекрывает любой источник.

## Type propagation — сторона **VectRE**

Требует того, что есть только у нас:
- **`call_graph`** — межпроцедурный граф вызовов (`vect_db::call_graph`).
- **SSA** — `vect_db::vir_ssa` / `vir_ssa_raw`.
- **inter-procedural fixed-point** — пока нет; всё готово, чтобы добавить.

Сейчас `signature()` считает **intra**-procedural: локальная calling
convention + `preserved` + `frame` + `noreturn`. Полная IP-propagation —
это fixed-point над call_graph: сигнатура вызываемого уточняет типы
аргументов вызывающего, тип возвращаемого — тип получателя.

Семена для распространения — от rdex:
- **Windows API прототипы** — модели vcruntime/ntdll/kernel32 с типами.
- **RTTI** — MSVC RTTI-структуры в `.rdata`.
- **.NET metadata** — COR20 header + типы методов.
- **Calling convention из пролога / unwind** — `.pdata` + prolog-паттерны
  (у нас на этом же построен `signature()`).

Мы получаем как `TypeSeed { addr, calling_convention, params, ret,
provenance }` и запускаем IP-fixed-point.

## Интеграционные шаги на нашей стороне (когда FLIRT из rdex прилетит)

Ничего делать **сейчас** не надо. Ждём флаг «FLIRT-функциональность
включена в rdex»; тогда — по порядку:

1. **`SeedKind::FlirtMatch { library, name, pattern_hash }`** в
   `crates/vect-image/src/seeds.rs` рядом с `TlsCallback` / `GuardCf` /
   `ScopeHandler`. Discovery уже переваривает `SeedEntry` — FLIRT-совпадения
   становятся ещё одним источником начал функций.
2. **`NameSource`-enum** в `FunctionRow` — сейчас имя `String`; расширить
   до `(String, NameSource)` или добавить поле с провенансом. Варианты:
   `Overlay`, `Pdb`, `Export`, `Flirt { library, pattern }`, `Discovered`.
3. **Приоритет** в `folded_names` / `names_va`: overlay > pdb > export >
   flirt > discovered.
4. **UI**: иконка в колонке Functions по источнику имени, tooltip с
   `library` и `pattern` (для ручной проверки аналитиком).
5. **Инвалидация**: `Msg::FlirtRematched` (аналог `Msg::FunctionsPartial`)
   — сбрасывает `App::names_arc_cache` для образа, чтобы новые FLIRT-имена
   разлетелись по `Job::Snapshot`/`Xrefs`/`ListingChunk`.

## Type-propagation-план (VectRE, F-стадия)

После того как FLIRT + rdex-модели Windows API стабилизируются:

1. `crates/vect-analysis/src/type_seeds.rs` — потребитель rdex-моделей
   (Windows API + RTTI + .NET) → `Vec<TypeSeed>`.
2. Salsa-запрос `propagated_signatures(db, img) -> BTreeMap<u64, Signature>`
   — fixed-point над call_graph. Потолок итераций — как у `signature()`
   (32), см. [feedback-signature-cycle-cap].
3. Обновление `signature()`: принимает `propagated_signatures` как ещё
   один источник, но локальная inference побеждает при явных доказательствах
   из кода функции (пролог, unwind, uses в SSA).
4. Oracle: сравнение с PDB-типами корпуса (calls-x64-Od, lua-x64-O2) —
   IP-propagation не должна ухудшать точность intra-propagation, только
   заполнять пропуски.

## Что записать в memory

- `[project] flirt-in-rdex` — FLIRT-сопоставление живёт в rdex; VectRE
  консюмит через `SeedKind::FlirtMatch` + `NameSource::Flirt`. Причина
  выше.
- `[project] type-propagation-boundary` — inter-procedural propagation —
  наше; семена типов (Windows API / RTTI / .NET / calling convention из
  unwind) — rdex.

## Связанные документы

- `../remu64/docs/VECTRE-HANDOFF.md` — общий handoff, что VectRE перестал
  дублировать после интеграции rdex.
- `docs/rdex-requests-2026-09-18.md` — предыдущий раунд запросов к rdex.
- `docs/rdex-requests-unwind-info.md` — тот же жанр, отдельный запрос.
- Аудит autoanalyze — коммит `1c65e0f`, разбор copy-waste (F1+F2+F3+F6);
  измеренное ускорение на r_clmods_dump.dll — ~75% (30 мин → ~7-8 мин).
