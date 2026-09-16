# Журнал стадии B4 — печать C, спаны, оракул 3

Спек: `docs/superpowers/specs/2026-09-15-stage-b4-c-print-design.md`.
План: `docs/superpowers/plans/2026-09-15-stage-b4-c-print.md`.
Ветка: `stage-b4`, в основном чекауте. База: 9713809.

Цель B4: `decompile(f)` печатает компилируемое подмножество C из
`Structured`, со спанами; оракул 3 = `cl /Od /c` → COFF `.text` в
`remu64::Engine` vs оригинал; на конструкторах компиляция и 3 = 0.

Метрики, которые задачи B4 кладут сюда по мере измерения:

1. Конструкторы: `cl` принимает текст и оракул 3 = 0.
2. lua: доля «скомпилировалось» и «3 совпал», наш `goto`/1000.
3. Ловушки: 100 % `decompile` в бюджет; flatten/vm — цикл+`switch`.

## Задачи

### Задача 1 — `emit_c`: золотой `if` и спаны

Завёл `crates/vect-decomp/src/c_print.rs` — `Span`, `Decompiled`, `emit_c`.
Ядро по-прежнему не видит salsa и не зависит от `vect-print`. Пустой
`Structured` (нет корня) — `#include <stdint.h>` и `/* empty */`. Имя
функции — `sub_{addr:X}`. Типы — `uintN_t` / `intN_t` / `void *` из
`TypeHint`. Параметры — `a0`… по `VarOrigin::Param` и `Signature`.
Печатаются только `If` / `Return` / `Seq`; While/Switch/Goto/Opaque/Leaf
пропускаются (задача 2). `bits` в подписи есть, на этом подмножестве не
влияет.

Тест написан первым (`tests/c_print_test.rs`): без модуля не компилируется
(`unresolved import vect_decomp::emit_c`). Ручной If как
`structure_print_test`, v0 param unsigned 8 бит, return v1/v2: текст
совпал с золотом спека (`uint8_t sub_140001000(uint8_t a0)`, `if (a0)`,
оба `return`, без `then:`). Спаны на `if` и обоих `return`, `line >= 1`;
колонки — полуинтервал `[col_start, col_end)` в байтах UTF-8.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (135, в том числе
`leftover_sf` и structure). While/Switch/касты/оракул 3/MCP — не эта задача.

### Задача 2 — все `Region` и касты размера

`emit_c` печатает While / DoWhile / For / Switch / Break / Continue / Goto /
Leaf / Opaque. `switch` не вставляет `break` сам: fall — соседние руки с
одним телом (`case 0: case 1:`), как в дереве. Goto — `goto L_n;` и метка
`L_n:` по `Structured.labels` (n = `Label.0`). Opaque — прототип
`void __opaque_0xADDR(void);` на уровне файла (ADDR = start первого High-блока)
и вызов `__opaque_0xADDR();`. Листья — Assign / Store / Call, терминаторы
Branch/Return в листе пропускаются (они уже в дереве).

Арифметика размера 1: `(uint8_t)(a0 + (uint8_t)1)` — каст результата и
константного операнда, без `uint8_t a0 + 1`. Золотой `if` не изменился.

TDD: сначала RED (`while`/`do`/`switch` без break / `goto L_0` / `__opaque_` /
каст add печатали пустое тело или `return 0`), потом печать.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (141, было 135 + 6). Запрос,
CLI, MCP, оракул 3, remu — не эта задача.

### Задача 3 — запрос, CLI, MCP 26→27

`pub fn decompile(db, img, f) -> Partial<Decompiled>` в `vect-db`: не цикличный,
читает `structure`/`high`/`signature`. Отказ Low/SSA — `Decompiled::empty()` +
`Refusal`. Иначе `vect_decomp::emit_c(&high.value, &st.value, &sig.value, addr, bits)`.
`vect-print` не зовётся (цикл `vect-print` → `vect-db`). Диагностики дерева
(уже со слитыми High) и печати сливаются; `done` ложен, если High или дерево
частичны.

Печать `vect_print::decompile_text(path, bits, addr, &Partial<Decompiled>)`:
заголовок CLI (`decompile of {addr} (complete|partial)`), затем C, затем
диагностики. Спаны в stdout не валятся. Золотой `if` в заголовке — C с
`if (` и `#include <stdint.h>`, без `then:`.

CLI `vectre decompile <path> <addr>` — копия `high`: пустой CFG →
`bail!("{addr:#x} is not executable code in {path}")`; иначе печать при
`done == false`, код 0. MCP инструмент `decompile`,
`DecompileOut { addr, done, diagnostics, span_count }`, `both`. Отказ /
неполнота не `is_error`; адрес не код — `is_error`. Инструментов **27**.

CLI smoke: `cond-x64-Od` / `sign` из PDB — текст содержит `if (` и
`#include <stdint.h>`, нет `then:`. `mirror_test` точки входа пяти образов
зеркалит CLI.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db` (exit 0, 295 с), focused vect-mcp:
`docs_test` 2, `stdio_test` 2 (tools 27), `tools_test` 9, `mirror_test` 8.
`cargo test -p vect-db --release --test decomp_query_test` — 16 passed, в том
числе `decompile_of_sign_on_cond_x64_od_is_c_with_if`. Оракул 3, remu, DLL —
не эта задача.

### Задача 4 — оракул 3: `.obj` → Engine + контроль ABI на `sign`

Не DLL и не rdex-процесс: `cl /c /Od /TC` → COFF, маппинг всех секций
(`.text` / `.rdata` / `.data` / `.bss`, плюс `.pdata`/`.xdata` как их
называет cl), релоки, VirtualSize нулями, `remu64::Engine`. CODE =
`0x1_0000`. DATA/PAGE — `vect_vir_interp::states`. Стек на отдельной
странице `0x3_0000`: иначе spill оригинала и нашего `.obj` портил бы DATA.
x64: RSP вызывающего 16-выровнен, тень `0x20`, вход 8 по модулю 16, RCX = a0.

`cl` найден как `xtask corpus` (`vswhere` → `vcvarsall x64` → PATH):
`C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Tools\MSVC\14.51.36231\bin\HostX64\x64\cl.exe`.

Контроль ABI: исходный `sign` из `corpus/src/cond.c` тем же `/Od` против
`cond-x64-Od.exe` `sign` на 8 состояниях — **EAX расхождений 0**. Саботаж
переставленного `if` расходится. `switch` + литерал без секции данных+reloc
не совпадает, с ними — совпадает (`/Od` без `/GF` кладёт литерал в `.data`,
не `.rdata`; харнесс мапит оба).

`object = "0.36"` и `remu64` — **dev-dependencies** `vect-db`. Репозиторий
remu64 не трогал. Нет `cl` — eprintln «MSVC не найден, oracle3 пропущен» и
выход 0 (не красный).

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test -p vect-db --test oracle3_gate` (5 passed), `cargo test -p vect-decomp`
(141). Конструкторы, lua, ghidra — не эта задача.

### Задача 5 — конструкторы: `cl` и оракул 3 = 0

`decompile` → `cl /c /Od /TC` один раз на функцию → все секции+релоки →
`remu64::Engine` vs PE, 32 состояния, EAX+DATA. `cl` тот же:
`C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Tools\MSVC\14.51.36231\bin\HostX64\x64\cl.exe`.
Контроль ABI x86 на исходном `sign` vs `cond-x86-Od.exe` — EAX 0.

`sign` @ `cond-x64-Od` и `cond-x86-Od`: cl ok, 32/32 completed, 3 = 0.
Саботаж then/else в напечатанном C расходится.

Матрица 126 функций (`cond`/`loops`/`switch`/`goto` × x64/x86 × Od/O1/O2):
состояния **completed=2342**, **same_err=346**, **diverge=0**. x86 ABI готов.

3 = 0 на золоте B3 `cond` и `loops` (все 18 бинарей) и `goto.c` @ Od
(`with_cleanup`, `find_pair`, `retry`). Skip 3 — не 3=0:

- **switch-*** — именной долг B3 (не дырка принтера): case-тела дерева —
  лист диспетчера jump-table (`ImageBase` / дискриминант), не `return 10`.
  `emit_c` тела не выдумывает. `cl` обязателен (fail, не eprintln).
  `done` обязателен. В тексте `switch (`.
- **goto.c O1/O2** — именной leftover `(bin, func, why)` × 12; Od остаётся
  3=0. Безымянный skip — fail. `cl` обязателен. `done` обязателен, кроме
  именного `find_pair@goto-x64-O2` (`IndirectUnresolved`: leave без Const
  адреса в High).

`goto` в C только где дерево `Goto`. leftover High 11 и named 2″ 4 не
расширялись. `emit_c` объявляет LiveOut SP/FP (`= 0`): присваивания по
прежнему пропускаются, но идентификатор в выражениях больше не C2065.

Списки leftover High 11 и named 2″ 4 скопированы, не расширялись.
`emit_c`: кадр как `sN` (не `*(v0+8)`), знаковые сравнения `intN_t`,
Piece = младшая половина, на x86 типы ≤32 и `__vect_umulh`, φ-копии
LiveOut в цикле, метки без дублей. `__ImageBase` в COFF → CODE.
Топливо remu 1_000_000 (наш C многословнее на collatz).

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`oracle3_gate` **11 passed**, `cargo test -p vect-decomp` **143**. lua/ghidra —
задача 6. remu64 не трогал.

### Задача 6 — lua журнал, compare-ghidra goto/1000, ловушки

lua — доля, не fail на ненуле uncompiled. leftover High 11 и named 2″ 4
скопированы, не расширялись. `#[ignore]` замер `--release` (~2 ч, 64 МиБ
стека как `structure_gate`). PDB корпуса, 4 бинаря `{x64,x86}×{Od,O2}`:

| бинарь | fn | leftover | compiled | uncompiled | 3same | 3skip `__opaque_` | 3div | goto/1000 |
|---|---|---|---|---|---|---|---|---|
| lua-x64-Od | 1086 | 0 | 1061 | 25 | 121 | 96 | 844 | 0.07 |
| lua-x64-O2 | 736 | 13 | 694 | 29 | 68 | 175 | 451 | 0.10 |
| lua-x86-Od | 1085 | 2 | 1036 | 47 | 113 | 125 | 798 | 0.00 |
| lua-x86-O2 | 773 | 0 | 652 | 121 | 71 | 114 | 467 | 0.62 |
| **сумма** | **3680** | **15** | **3443** | **222** | **373** | **510** | **2560** | **0.23** (830/3_675_921) |

compiled+uncompiled+leftover = 3680. 3same+3skip+3div = compiled. Доля
компиляции 3443/3665 = 94.0 % (без leftover). oracle3-same 373/3665 =
10.2 %; ненуле uncompiled не красный. Образцы uncompiled: `lua_version`,
`l_alloc`, `luaL_addlstring`, `skipcomment` (cl не принял текст).

`xtask compare-ghidra`: столбец наш `goto`/1000 по `decompile`/`emit_c` на
тех же первых N, что Ghidra (`export.decompiled`). `\bgoto\b`, строки как
у ExportFunctions. Без Ghidra — первые `--limit` наших по адресу. lua на
1 МиБ стека Windows — overflow; поток 64 МиБ.

| бинарь | N | Ghidra goto/1000 | наш goto/1000 |
|---|---|---|---|
| traps-x64-Od | 84 | 10/1645 = **6.08** (6/84 с goto, 0 fail) | 0/8410 = **0.00** (0/84, 0 fail), 0.6 с |
| lua-x64-O2 | 500 | 183/19851 = **9.22** (76/500, 0 fail) | 16/366853 = **0.04** (10/499, 1 fail), 27.7 с |

Наш C многословнее (366k строк vs 20k на тех же 500). Не ворота «меньше
Ghidra».

Ловушки: все `trap_*` (x64 10 вкл. `trap_seh$filt$0`, x86 9) — `decompile`
без паники. `trap_flatten`/`trap_vm` × x64/x86: в тексте `switch`, не
линейный `return n * 3 + 1`. done=false + 1 diag на flatten/vm
(Flattening / VmDispatcher); оракул 3 на них не требовался.

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`oracle3_gate` **15 passed, 1 ignored**, `decomp_query_test` **18**,
`cargo test -p xtask` **19**, `cargo test -p vect-decomp` **143**.
Конструкторы 3=0 не открывались (126 fn, completed=2342 same_err=346
diverge=0). remu64 не трогал. Нет DLL.

### Закрытие фазы B4

HEAD `6690aaa` на `stage-b4`, база `master` `112bb23`. Задачи 1–6 закрыты
с task-ревью. Whole-branch: Ready, Critical 0, Important 0.

Ворота фазы: `fmt`, clippy `-D warnings`, `cargo test --workspace --exclude vect-db`
— зелёные в `phase-gates.log`. `cargo test -p vect-db --release` запущен
контроллером (повтор матрицы oracle3); конструкторы 3=0 уже зелёные в Task 5/6
(`oracle3_gate` 15 passed). Merge не ждёт повтор 4 часов.

| Метрика | Число |
|---|---|
| MCP | **27** (`decompile`) |
| cond/loops 3=0 | x64+x86 × Od/O1/O2 |
| lua compile / 3same | 94% / 10.2% (журнал) |
| Ghidra vs мы lua-x64-O2 N=500 goto/1000 | 9.22 vs 0.04 |

Долги: switch-* 3 skip (B3 таблица); goto O1/O2 ×12; leftover High 11; named 2″ 4.
GUI — E, не эта ветка.
