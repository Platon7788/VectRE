# Журнал стадии C — типы, PDB, ординалы, minidump

Спек: `docs/superpowers/specs/2026-09-16-stage-c-types-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-c-types.md`.
Ветка: `stage-c-types`, в основном чекауте. База: 2c944aa.

Цель C: PDB TPI и вывод типов в `emit_c`; ординалы экспорта — затравки
функций; minidump — read-only `Image` через rdex. GUI нет. remu64 не
править.

## Задачи

### Задача 1 — ординалы экспорта в тип и в затравки

`ExportedSymbol { name, addr, ordinal: u16 }`. `exports()` читает
`NumberOfFunctions` / AddressOfFunctions, не только Name Pointer Table:
слот без имени становится `ord_{ordinal}` (`ordinal = Base + index`).
Форвардеры и нулевые RVA по-прежнему не код. Именованные алиасы — как
раньше, по одному на имя; безымянные слоты дописываются после.

x86-затравка не менялась в `discover_functions`: вызывающий и так сеет
`exports().addr`. Пока безымянный слот терялся в `exports()`, спускать
было нечего.

TDD: фикстура PE с пустым `Export.name` пишет `NumberOfNames = 0`,
`NumberOfFunctions = 1`. RED — `an_ordinal_only_export_is_a_function_seed`
(`pipeline_test`, x86, `xor eax,eax; ret` сразу за `ret` точки входа):
`exports().len() == 0`. GREEN — слот в `exports()` с `ordinal == 1`,
имя `ord_1`, `discover_functions` его находит.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-image` (в т.ч. новый тест и
`never_panics`), `cargo test -p vect-analysis` (discovery). Minidump,
типы, MCP, remu64 — не эта задача.

Отклонение от таблицы спека §1: там `ordinal: Option<u16>`, в брифе и
плане — `u16`. Поле обязательное: у каждого слота AddressOfFunctions есть
`Base + index`. MCP `exports` ординал по-прежнему не отдаёт — задача 6.

### Задача 2 — minidump как Image; .sys = PE

`Image::open` / `open_bytes` нюхают сигнатуру `MDMP`: дамп идёт в
`rdex::MinidumpLoader::load` (временный файл — у loader только mmap/путь),
иначе PE. Захваченные диапазоны копируются в `DumpImage`; `bytes_at` ищет
диапазон, дырка между страницами — `None`, не нули и не hang. Модули —
`list_modules()`. Секции — захваченные диапазоны с `Permission::EXEC`.
Битый/усечённый дамп — `ImageError::NotAMinidump`, не panic. ARM64 дамп
отказывается. Экспорты/pdata модулей читаются с mapped PE-заголовков, если
эти страницы есть; импорты дампа пустые (`read_pe_imports` хочет `PeImage`).

`.sys` — тот же PE: тест `a_native_subsystem_pe_is_not_a_parse_reject`
открывает фикстуру с `IMAGE_SUBSYSTEM_NATIVE` (1).

TDD: RED `a_truncated_minidump_is_an_error_not_a_panic` (ошибка именует
minidump, не PE) и `a_minidump_fixture_yields_mapped_bytes` (компактный
дамп SystemInfo+MemoryList+ModuleList, не копия rdex CONTEXT-builder).
GREEN — sniff + rdex loader.

Ворота: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D
warnings`, `cargo test -p vect-image`. Вызов функций из дампа (H/remu),
PDB, правки remu64 — не эта задача.

Отклонения: `MinidumpLoader` не читает `&[u8]`, поэтому temp file.
`vect-image` напрямую зависит от `remu64` ради `Permission::EXEC` с
`MinidumpMemory`. PE `modules()` — один модуль с пустым именем.

### Задача 3 — `vect-types` + PDB TPI для `structs.c`

Новый крейт `vect-types` (salsa нет, `pdb2` нет): арена `TypeStore`,
`TypeId`, `Type` = Int/Ptr/Struct/Array/Void/Float/Unknown, `Field`.
`TypeStore::from_pdb` зовёт `vect_symbols::pdb_tpi` — один проход TPI
(`TypeFinder`) плюс добор примитивов по ссылкам. Незнакомый LF_* —
`Unknown`, не ошибка. Forward-ref на `point`/`node` схлопывается в полное
определение того же имени, поэтому `node.next` — `Ptr` на тот же `TypeId`.

`classify` сигнатур переведён на общую `primitive_kind_layout` (знак и
размер); класс `PdbArg` не менялся.

TDD: RED `point_from_structs_pdb_has_x_and_y` (`structs-x64-Od.pdb`,
пустое хранилище). GREEN — `point` size 8, x@0 i32, y@4 i32; `mixed` size
24 (tag/count/value/big/flags); `node` size 16, `next` @8 указатель на
себя. Усечённый PDB — ошибка, не паника.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-types`, `cargo test -p vect-symbols`.
Вывод типов, `emit_c`, MCP, remu64 — не эта задача.

Отклонения: union пишется как `Struct` (в `Type` нет варианта Union).
Лимита размера PDB, «как у образа», нет — `pdb2` читает сколько дали.
`PdbArg::Struct` по-прежнему size 0 у `scale` — связь с `TypeId` не эта
задача.

### Задача 4 — вывод типов по Load/Store без PDB

`vect_decomp::infer(high) -> TypeStore`. Каждый Load/Store `base+const`
размера n даёт поле `f{offset}` (`Int` signed, ширина доступа) на
структуре `T_N` параметра, который был базой; рядом — `Ptr` на неё
(4 или 8). Целый параметр без памяти не становится `char *`. PDB и
`emit_c` не трогали.

TDD: RED `mov_eax_from_rcx_infers_ptr_to_struct_f0_i32` на
`mov eax, [rcx]; ret` (High: `Load { addr: a0, size: 4 }`, пустой store).
GREEN — `T_0` size 4, `f0` @0 i32, `Ptr` size 8. Второй тест:
`mov eax, ecx; ret` — арена пустая.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (в т.ч. `leftover_sf`),
`cargo test -p vect-types`. `emit_c`, MCP, remu64 — не эта задача.

Отклонения: `infer` без `Budget` (план: `infer(high) -> TypeStore`).
`Var.ty` не заводили — печать в задаче 5. На x86 hint параметра — ширина
слота 8, поэтому `Ptr.size` по умолчанию 8. Копии через Assign и
индексный `base+index` не гоняем.

### Задача 5 — `emit_c` печатает поля структур; manhattan oracle3=0

`emit_c(..., types: Option<&TypeStore>)`. С PDB: перед функцией
`struct point { int32_t x; int32_t y; };`, параметр `struct point *a0`,
доступ `a0->x` / `a1->y`. Без PDB — `infer`: `struct T_0` и `a0->f0`.
PDB-имя (не `T_N`, не `_ldiv_t`) побеждает вывод на том же смещении.
Касты B4 на скалярах не трогали. `None` — как B4.

На корпусе параметр живёт в домашнем слоте (`s8 = a0`, Load через
`Frame{8}` / `Frame{16}`), а не в `VarOrigin::Param`. `infer` сеет
домашние слоты (`offset/ptr-1`) и peel'ит Load этого слота как базу
указателя; Load/Store класса `Frame` сами по себе — не поля.

`decompile` передаёт `infer(high)` в `emit_c` (PDB — задача 6).
`manhattan@structs-x64-Od`: `struct T_0`/`T_1`, `a0->f0`/`a1->f4`, 3=0.
x86 то же, 3=0. Золотой `if` B4 и `leftover_sf` зелёные.

TDD: RED золотой фрагмент `point` (печать без типов — `*(uint32_t *)(a0)`).
GREEN — `point_from_structs_pdb_prints_struct_and_field_access`,
`without_pdb_inferred_f0_still_prints_and_is_c`,
`pdb_struct_wins_over_inferred_t_n_on_conflict`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp --test c_print_test`,
`leftover_sf`, `cargo test -p vect-db --test oracle3_gate manhattan`.
MCP types, remu64 — не эта задача.

Отклонения: `Var.ty` нет — привязка по доступам и домашним слотам.
Диагностики конфликта PDB/infer нет (печатаем PDB). Полный TPI содержит
CRT-структуры с тем же layout (`_ldiv_t`); фильтр — пользовательское имя.

### Задача 6 — запрос `types`, MCP 28, decompile с PDB

`types(db, img, f) -> Partial<TypeStore>`: не цикличный, читает `high` и
sidecar PDB (`ImageInput.pdb`, байты кладёт opener). Нет PDB — `infer`,
`done: true`. PDB есть — `from_pdb` в ту же арену, печать выбирает
`point`, не `T_0`. Битый PDB — `DiagnosticKind::PdbTypes`, арена как без
PDB. Срез `types_for_func` — только структуры параметров функции, не весь
TPI. `decompile` передаёт эту арену в `emit_c`.

CLI `vectre types` зеркалит `high`. MCP инструмент `types` (28): не-код
`is_error`, нет PDB — не ошибка. `exports` отдаёт `ordinal`. Opener CLI/MCP
читает `{path}.pdb`.

TDD: RED `docs_test` 28 и `manhattan` decompile `struct point` / `a0->x`.
GREEN — запрос, sidecar, инструмент, оракул 3 manhattan = 0.

Ворота: `fmt`, clippy workspace `-D warnings`, `docs_test` 28,
`c_print_test`, `oracle3_gate manhattan`, `stdio_test`, `tools_test`,
`mirror_test` (types). remu64 не правили. Нет merge, нет push.

### Merge-gate fix — `slice_store` держит рекурсивный `node`

`types_for_func` / `slice_store` терял цикл `node → Ptr(node)`: intern
требовал `deps_ready`, прогресс останавливался на Int, структура не
попадала в срез. `decompile` `chain_sum` с PDB печатал B4-касты, не
`a0->value` / `a0->next`. Как `from_pdb`: placeholder intern, потом
`TypeStore::set`. Пины: `types`/`decompile` `chain_sum` — `struct node` и
поля; `fill` — `struct mixed`. manhattan `struct point` без регрессии.

### Закрытие фазы C

HEAD `13366ea` на `stage-c-types`, база `master` `7198fe4`. Задачи 1–6 Approved;
merge-gate recursive `node` ADDRESSED (`13366ea`). Whole-branch Ready.

MCP **28** (`types`). `manhattan` / `chain_sum` / `fill` с PDB печатают
`struct point` / `node` / `mixed`. oracle3 manhattan = 0. Minidump — rdex
read-only. Ординалы экспорта — затравки. remu64 не правили. GUI (E) не
открывали.

Долги: unmetered infer; `Var.ty`; dump IAT пустой; PdbArg::Struct size 0;
PDB size cap.
