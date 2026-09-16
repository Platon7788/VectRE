# Стадия C — типы, PDB, покрытие образа (dll/exe/sys/dmp)

Дата: 2026-09-16. Предшественники: архитектура §1, §6.3 слабый оракул PDB, §9.3; B4 `emit_c` печатает `uintN_t` / `void *`. GUI (E) **пропущена** по решению владельца: логика раньше UI.

Это **спек**, не план. Судья — тесты и PDB, не «похоже на IDA».

## 1. Что стадия решает

B4 даёт компилируемый C без структур: `a->x` выглядит как `*(int32_t *)((uint8_t *)a0 + 0)`. C восстанавливает **типы**: PDB TPI, вывод по доступам High, печать `struct point { int32_t x; int32_t y; }`.

Параллельно закрываются дыры анализа образа, без которых «современный декомпилятор dll/exe/sys/dmp» врёт ещё до типов:

| Формат | Сейчас | C обязана |
|---|---|---|
| `.exe` / `.dll` | PE, работает | не ломать |
| `.sys` | PE, парсер умеет; нет явного теста | smoke: `Image::open` + `functions` на native PE (подсистема Native = тот же PE) |
| `.dmp` | в архитектуре «minidump как источник образа»; **не реализовано** | read-only `Image` через rdex minidump: секции/байты/модули, CFG если есть код. **Не** вызов функций в дампе (это H/remu) |
| ординал экспорта | читается, в `ExportedSymbol` нет, x86-затравка функций только по имени | `ordinal: Option<u16>`; безымянные слоты AddressOfFunctions — затравки |

Не входит: E UI, D redb, G unflatten/VMP, H процесс/hash-IAT/эмуляция, Fastcall/.pdata/noreturn-CFG (долги B0/B1), ELF, Lua 5.5.1.

## 2. Ворота

### 2.1 Структуры корпуса

`structs.c` × `{x64,x86}` × `{/Od,/O1,/O2}` (как собирает xtask):

- С PDB: `decompile` `manhattan` содержит `struct point` и поля `x`/`y`, не только `*(int32_t *)(…+0)`.
- `fill` / `sum_list` — поля `mixed` / `node`.
- Оракул 3 на `manhattan`/`fill` **остаётся 0** (типы — печать, не другая семантика). Нет PDB — вывод по Load: смещение+размер → поле `f0`/`f4`, всё ещё компилируется, 3 = 0.

Слабый оракул: для функций корпуса с PDB доля «сигнатура совпала с `PdbSignature`» — журнал; регресс против B1 не молчать. Типы агрегатов: `PdbArg::Struct` связывается с `TypeId`, не остаётся `void *` на `scale` из `structs.c`.

### 2.2 Образ

- Экспорт только по ординалу (нет имени в Name Pointer Table) — в `exports()` и в затравке `discover_functions`. Форвардеры по-прежнему не код.
- Minidump: открытие не паникует; пустой/битый дамп → `ImageError`. На валидном фикстуре rdex (не копипаста builder’а — вызов rdex) видны модули и байты mapped range.
- `.sys`: тот же `Image::open`; тест — PE с `IMAGE_SUBSYSTEM_NATIVE` или корпусный `.sys`, если появится. Не отдельный формат.

### 2.3 Тотальность

Нет PDB → типы из High, не Refusal всего `decompile`. Битый PDB → диагностика `PdbTypes`, печать как B4. Паника в `pdb2`/типах — красный.

## 3. Типы

Крейт `vect-types` (архитектура). salsa не видит. `vect-decomp` принимает `&TypeStore`.

```text
TypeId(u32)
Type =
  Int { signed: bool, size: u16 }
| Ptr { pointee: TypeId, size: u16 }   // 4 или 8
| Struct { name: String, size: u32, fields: Vec<Field> }
| Array { elem: TypeId, count: Option<u32> }
| Void | Float { size: u16 } | Unknown { size: u16 }

Field { name: String, offset: u32, ty: TypeId }
```

`TypeHint` High остаётся грубым. `Var.ty: Option<TypeId>` — новое, необязательное. Без типа — как B4.

PDB: расширить `vect-symbols` TPI (`LF_STRUCTURE` / `LF_POINTER` / примитивы) → `TypeStore`. Не копировать `pdb2` в decomp. Имена MSVC без лишнего демангла для C-структур корпуса.

Вывод без PDB: каждый `Load`/`Store` по `base + const` даёт поле размера Load. Класс `T_N` на параметр-указатель. Не выдумывать `char*` для всего.

Конфликт PDB vs вывод: PDB побеждает; расхождение — диагностика, печать PDB.

## 4. Печать

`emit_c` при наличии `TypeStore`:

- объявить `struct point { int32_t x; int32_t y; };` перед функциями (один раз на тип);
- параметр `struct point *a0`;
- доступ `a0->x`, не `*(int32_t *)((uint8_t *)a0 + 0)`, если смещение совпало с полем.

Касты размера B4 не отменять на скалярах. Оракул 3: тот же load/store.

## 5. Запросы / MCP

- `types(db, img, f) -> Partial<TypeStore>` или срез типов функции. Не цикличный. Читает `high` + опционально PDB с диска (как `vect-symbols` сейчас).
- `decompile` передаёт типы в `emit_c`.
- MCP `types` — инструмент **28**. `docs/mcp.md`. Не-код `is_error`. Нет PDB — `done: true` с выведенными/`Unknown`, не ошибка.
- Не `cargo build -p vect-mcp --release`.

## 6. Minidump (не H)

`vect-image`: трейт или `Image::open_bytes` различает PE vs minidump signature (`MDMP`). Реализация через **rdex** (`minidump_loader`), path, без копипасты.

Даёт: список модулей, mapped байты, секции как в дампе. `functions` — экспорты/pdata модулей, если страницы есть. CFG/high/decompile — на диапазоне, который реально в дампе. Нет страницы → Refusal, не hang.

Не даёт: вызвать функцию в дампе (remu H), восстановить heap, расшифровать VMP.

## 7. Бюджет и риски

Только `vect_decomp::Budget` на вывод. PDB parse — синхронно, лимит размера файла как у образа (не читать терабайт TPI).

Риски: `pdb2` не знает всех LF_* — `Unknown` + журнал, не panic. Minidump частичный — Partial. Вывод типов врёт layout → 3 на structs.c красный (ворота).

## 8. Не входит

E UI, D redb, G, H (hash-IAT, процесс, вызов из dmp), Fastcall CFG, форвардеры как живые символы, delay-load исполнение, C++ RTTI/vftable (архитектура: «потом», не v1 C).

## 9. Набросок плана

1. Ординалы экспорта + затравки.
2. Minidump Image + .sys=PE.
3. `vect-types` + PDB TPI на `structs.c`.
4. Вывод по Load без PDB.
5. `emit_c` + золото + oracle3 `manhattan`.
6. Запрос `types`, MCP 28, `decompile` с типами.
