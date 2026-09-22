# rdex: UNWIND_INFO exception handlers как seed-источник (2026-09-22)

Продолжение серии `rdex-requests-2026-09-18.md` после закрытия ida-parity
и первой волны C-audit'ов. Один блок, одна цель: закрыть последний
класс «висящих» указателей в discovery — обработчики исключений,
которые PE прячет внутри `UNWIND_INFO`, а не в `.pdata`.

## Контекст

`rdex::read_unwind_info(image, rva) -> Option<UnwindInfo>` уже отдаёт
запись `UNWIND_INFO` для одной `RUNTIME_FUNCTION`. VectRE её читает
(например, для C4 chained-fragments). Не отдаёт сейчас **payload
после блока кодов** — тот, что живёт под флагами `UNW_FLAG_EHANDLER` /
`UNW_FLAG_UHANDLER`. А это ровно то, где спрятаны handler-адреса и
scope-table entries `__C_specific_handler`, каждый из которых — начало
настоящей функции.

Диагностика на VectRE-стороне: `xtask functions-audit` на
`target/release/vectre.exe` показывает 10 «dangling data-pointer
targets», все — «preceded by padding». Мы проверили — семь из них
кластеризованы на выравнивании 0x10 в диапазоне 0x1401648E0..0x140164940
и являются классическими target'ами `__C_specific_handler`, куда SEH
прыгает из scope entry. Ещё три разбросаны (0x140437E70, 0x1402ACC50,
0x140439870) — вероятно личные handler'ы (`ExceptionHandler` в
`UNWIND_INFO`), которые никем больше в бинаре не упоминаются, потому что
адреса передаются через таблицу scope, а не через `call`.

Discovery по указателям в данных этих target'ов **не подхватывает**:
у них атипичный пролог (нет `push rbp` / `sub rsp, imm`), а single-ref
data-pointer heuristic сознательно требует пролог — иначе рискнём
переклассифицировать «середины функций» в отдельные функции. Правильный
источник для них — сам PE, а не эвристика.

## Что нужно от rdex

**Одна функция**, расширяющая существующий парс `UNWIND_INFO`:

```rust
/// Обработчики исключений и scope-таблицы, объявленные в `.xdata`
/// через `UNWIND_INFO` (x86_64). Работает и с `chained` (`UNW_FLAG_CHAININFO`):
/// рекурсивно спускается к «корневой» записи и оттуда берёт flags/handler.
///
/// Каждое поле — RVA к исполняемому коду (не абсолютный адрес). Пустой
/// вектор — норма (в бинаре нет SEH или все UNWIND_INFO — CHAININFO
/// без своих handler'ов).
pub fn read_pe_seh_targets(image: &PeImage) -> Result<SehTargets, PeLoadError>;

pub struct SehTargets {
    /// `UNWIND_INFO::ExceptionHandler` для записей с
    /// `UNW_FLAG_EHANDLER` или `UNW_FLAG_UHANDLER`. Дубликаты
    /// сдедуплицированы, порядок стабилен (по возрастанию RVA
    /// исходной `RUNTIME_FUNCTION`).
    pub handlers: Vec<u32>,
    /// Записи `ScopeTable`, следующие за `ExceptionHandler`, когда
    /// handler — `__C_specific_handler` / `__CxxFrameHandler*`.
    /// Каждый entry — четыре RVA как в SDK (`SCOPE_TABLE_AMD64`).
    /// `handler` и `target` — исполняемые адреса функций (target часто
    /// нулевой у пунктуальных `__except`; ноль в вектор не попадает).
    pub scope_targets: Vec<u32>,
}
```

Тонкости, которые надо не потерять:

1. **Chained** (`UNW_FLAG_CHAININFO`). Payload лежит в «корне» цепочки —
   `chained` рекорды сами по себе handler-полей не имеют. Правильно —
   собрать root и с него читать flags/handler. Иначе половина реальных
   handler'ов не попадёт в `handlers`.
2. **`ExceptionData` — не всегда ScopeTable.** Это payload, чью
   интерпретацию задаёт сам handler. Формат `SCOPE_TABLE_AMD64`
   действителен только для `__C_specific_handler` / его вариантов.
   Для остальных handler'ов нужно `scope_targets` НЕ добавлять — там
   могут быть указатели на C++ типовые таблицы, `try/catch` mapping и
   т.п., которые не есть код. Определять C-specific handler по имени
   не выйдет (символы не всегда есть). Практичное правило: `scope_targets`
   заполняем только если RVA `ExceptionHandler` **сам** резолвится в
   функцию, которая мнемонически похожа на `__C_specific_handler`
   (короткая обёртка `mov rax, ...; jmp ...`) — то есть отдать
   классификацию VectRE'у, а `rdex` пусть отдаёт raw RVA + `handler_rva`
   отдельным полем, чтобы мы могли сами решить. Тогда точнее:

   ```rust
   pub struct SehTargets {
       pub handlers: Vec<u32>,
       /// Пары `(handler_rva, scope_entry_rvas)` — по одной паре на каждую
       /// `RUNTIME_FUNCTION`, где `handler_rva` был установлен. Пусто —
       /// нет handler'ов вообще. `scope_entry_rvas` длины ≥ 1 идут только
       /// у C-specific handler'ов, но проверку «это C-specific?» VectRE
       /// делает сама на своей стороне; вы просто читаете четыре RVA из
       /// `SCOPE_TABLE_AMD64` (Count + Count × 4 × u32) и отдаёте их
       /// без интерпретации: `[begin, end, handler, target, begin, ...]`.
       pub scopes: Vec<(u32, Vec<u32>)>,
   }
   ```

   Так VectRE:
   - в discovery добавляет **`handlers`** как безусловные seed'ы;
   - для `scopes` сначала проверяет, что `handler_rva` — сам похож на
     C-specific handler (короткий thunk, `sane_function` проходит), и
     только тогда берёт четвёрки RVA как seed'ы.

3. **Padding / alignment.** Payload идёт сразу после блока кодов, но
   `SizeOfCodes` округляется до чётности (одна `UNWIND_CODE` — 2
   байта). `handler` — `u32` без выравнивания на 4; ScopeTable —
   `u32 Count` тоже без выравнивания. Осторожно с off-by-two.

4. **x86 (32-bit).** UNWIND_INFO у x86 нет. `pe_seh_targets` под
   x86 возвращает `Ok(SehTargets::default())`. `LoadConfig::SEHandlerTable`
   на x86 у вас уже читается — этот источник закрывает x86-случай и
   отдельного расширения не требует.

5. **Отказы.** Тот же `PeLoadError`, что и у соседних `read_pe_*`
   функций. Битая `UNWIND_INFO` — не «весь образ отказал», а
   `SehTargets::default()` + запись в diagnostics; см. п. 3-4
   `rdex-requests-2026-09-18.md` про lenient-загрузку.

## Как VectRE это использует

Один call site в `vect-analysis::discovery::discover_functions`,
рядом с существующим `data_pointer_seeds`:

```rust
// Раньше `data_pointer_seeds`
if let Ok(seh) = rdex::read_pe_seh_targets(image) {
    for h in &seh.handlers {
        seeds.push(image.base() + u64::from(*h));
    }
    for (handler_rva, scope) in &seh.scopes {
        let handler_addr = image.base() + u64::from(*handler_rva);
        if sane_function(code, dis, handler_addr)
            && is_c_specific_handler_shape(code, dis, handler_addr)
        {
            // Четвёрки [begin, end, handler, target] — берём handler и target.
            for chunk in scope.chunks_exact(4) {
                let handler = chunk[2];
                let target = chunk[3];
                if handler != 0 {
                    seeds.push(image.base() + u64::from(handler));
                }
                if target != 0 {
                    seeds.push(image.base() + u64::from(target));
                }
            }
        }
    }
}
```

`is_c_specific_handler_shape` — 10-строчная функция на нашей стороне
(проверяет типичный пролог thunk'а `xchg r8, rcx; mov rax, ...; jmp
__C_specific_handler_impl`). Держим её у себя, потому что бинарь может
использовать модифицированный `__C_specific_handler` (`gs`-cookie,
custom-CFG) и правило «форма» лучше жить рядом с discovery.

## Ожидаемый эффект (проверяемый)

`xtask functions-audit target/release/vectre.exe`:

- **до:** `data_pointer_targets_without_function=10 (preceded by
  padding: 10)`
- **после:** `data_pointer_targets_without_function=0`,
  ours=15113 (было 15103; +10 handler'ов).

corpus_gate: **не должен упасть**. Handler'ы, которые попадают в
`handlers`, — либо уже есть в PDB как отдельные procedures (тогда
`recall` растёт, «beyond PDB» не увеличивается), либо покрыты правилом
«thunk import» / «внутри тела процедуры» из `is_explained`. Если
всё-таки увидим новый «beyond PDB, не объяснённый» — это будет одна из
двух вещей: (а) реальный handler, не помеченный `Procedure` в PDB (норма,
он функция), либо (б) RVA `target` scope entry указывает не на функцию,
а на continuation внутри той же процедуры — фиксится расширением
правила `is_explained` (уже допускает continuation-адреса `call` внутри
процедуры; scope `target` подпадает под ту же логику).

## Границы

- **Не** просим менять формат `read_unwind_info` — новая функция
  живёт рядом, старая читает одну запись как раньше.
- **Не** нужен PE64-only guard: пусть `pe_seh_targets` под x86
  возвращает пустой результат, а `SehTargets::default()` документирует
  «на этой архитектуре пусто, ищи в LoadConfig».
- Оракул с host'ом не нужен — это чистый парс формата, тест сравнением
  с dumpbin / `llvm-readobj --unwind` покроет.

## Ссылки

- MS x64 UNWIND_INFO: <https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64>
- `SCOPE_TABLE_AMD64`: winnt.h, комментарий выше `struct _SCOPE_TABLE_AMD64`.
- Наш audit: `xtask/src/functions_audit.rs`.
- Наш seed pass: `crates/vect-analysis/src/discovery.rs::data_pointer_seeds`.

## Итог

Одна функция, один call site у нас, ноль корпуса-регрессий, закрытие
0.07 %-gap до 100 % на stripped-PE. После `Ok` на этой стороне у Remu
задача превращается в две строчки в `VECTRE-REQUESTS-STATUS.md` и одну
запись в `ROADMAP.md` в подходящей волне.
