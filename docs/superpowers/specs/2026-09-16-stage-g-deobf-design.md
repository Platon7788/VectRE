# Стадия G — деобфускация: MBA, opaque, unflatten, VM корпуса

Дата: 2026-09-16. Архитектура §2 (G зависит от B), §3 `vect-deobf`, §5.2–5.4
зонтика B, §11 `egg` 0.11. D в master. GUI (E) **пропущена**.

Это **спек**, не план. Судья — корпус ловушек и оракулы, не «похоже на IDA».

## 1. Что стадия решает

B печатает C и **называет** ловушку (`Flattening`, `VmDispatcher`, `OpaquePredicate`,
`IndirectUnresolved`). На `trap_flatten` / `trap_vm` текст — диспетчер `switch`,
не `3x+1` / `(x+2)*3`. На `trap_opaque` живы обе ветки, хотя `else` мёртв.
Аналитик dll/exe/sys/dmp под CFF/MBA/простой VM видит интерпретатор обфускации.

G **пробивает** эти ловушки и подставляет результат в тот же конвейер High →
structure → `emit_c`. Декомпилятор не зависает. Что не доказано — `Partial` с
диагностикой, не молчаливый мусор.

Параллельно закрываются дыры прошлых фаз, без которых G врёт на том же входе:

| Дыра | Сейчас | G обязана |
|---|---|---|
| `recover_cfg` не идёт по `BranchInd` | таблица `switch` живёт в discovery; CFG функции обрывается | цели таблицы в образе — рёбра CFG / руки High, иначе unflatten/vm не из чего сшивать |
| `trap_indirect` | `Opaque` / `Goto` / `IndirectUnresolved` | четыре цели из `.rdata` — именованные вызовы, не висячий косвенный |
| `trap_overlap` | два перекрывающихся блока | исполняемый путь (`x+1`) в C; оракул 3 = 0 если `cl` есть |
| MBA сверх одного тождества B2 | `(x^y)+((x&y)<<1) → x+y` | пакет именованных тождеств, каждое с eval vs SSA |

Форматы: тот же PE (exe/dll/sys Native) и minidump (C). Деобф работает на
байтах, которые `Image` отдаёт. Нет страницы в дампе → `Partial`, не hang, не
вызов функции (это H/remu).

## 2. Ворота

Корпус: `corpus/traps/*` × `{x64,x86}` × `/Od` (`cargo xtask traps`). `/O1`/`O2`
ловушек — журнал, не fail, если `/Od` зелёный (MSVC может выкинуть диспетчер).

| # | Вход | После G | Оракул |
|---|---|---|---|
| 1 | `trap_opaque` | C без мёртвого `else` (`^ 0x5A5A` нет в тексте); семантика `x+5` | 3 = 0 |
| 2 | `trap_flatten` | C без диспетчера `for+switch(state)`; семантика `3x+1` | 3 = 0 |
| 3 | `trap_vm` | C без цикла по `code[pc]`; семантика `(x+2)*3` | 3 = 0 |
| 4 | `trap_indirect` | C содержит четыре цели (`ind_a`… или их тела/`sub_*` по адресам таблицы), не один `__opaque` | 3 = 0 или именной skip с why |
| 5 | `trap_overlap` | C семантика `x+1`; не hang | 3 = 0 если компилируется |
| 6 | MBA-пакет | каждое тождество: High после rewrite eval = SSA на 8 состояниях; саботаж ломает | 2′ |
| 7 | Тотальность | все `trap_*` (x64 10, x86 9) `decompile` в бюджете Default, 0 паник | — |
| 8 | Регресс | leftover High 11 / named 2″ 4 **не расширять**; cond/loops 3 = 0 не открывать | — |

Нет `cl` — oracle3 `#[ignore]` + журнал, как B4. С `cl` — fail на ненуле у 1–3.

Успешный деобф: `done: true` у `high`/`structure`/`decompile`. Диагностика
`Flattening` / `VmDispatcher` / `OpaquePredicate` **остаётся** с message
`recovered`, чтобы агент видел, что было. Тесты B3 «есть Flattening и нет
`x*3+1`» **меняются** в задачах unflatten/vm: после G как раз есть `3x+1`.

## 3. Крейт и место в конвейере

Новый крейт `vect-deobf` (архитектура §3). **salsa нет. rayon нет.** Базу не видит.
`egg` 0.11 — workspace. `vect-vir-interp` — для конкретной интерпретации VM /
opaque на тех же состояниях, что оракул 2. **remu64 не зависимость и не править.**

```
vir_ssa → build_high → simplify → deobf → structure → emit_c
```

`vect_db::high` после `simplify` зовёт `vect_deobf::deobf(&mut HighFunc, &SsaFunc,
pages, Budget::deterministic(Default))`. Запрос по-прежнему детерминированный
(без wall). Fast, если появится у `high`, деобф не зовёт. Сегодня `high` всегда
Default — деобф всегда.

Ядро:

```rust
pub fn deobf(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    pages: Option<&dyn ByteSource>,
    meter: &mut Meter,
) -> Vec<Diagnostic>
```

Порядок внутри: MBA → opaque → jump-table edges (если High ещё не видит руки)
→ unflatten → vm. Каждый шаг тратит `Meter`; исчерпание — стоп, уже сделанное
не откатывается (как `simplify`), `BudgetExhausted` в диагностиках.

Не копировать `Engine` remu в High. Не писать overlay в salsa. Не UI.

## 4. MBA

B2 оставляет одно тождество в `high_simplify` — **не переносить** (риск leftover
High). G добавляет пакет в `vect-deobf`, те же ширины, что HighLang.

Именной пакет (каждое — rewrite + eval vs SSA; правило без оракула не принимается):

| id | Тождество | Заметка |
|---|---|---|
| mba-add-andor | `(x&y) + (x\|y) → x+y` | без сдвига |
| mba-xor-orand | `(x\|y) - (x&y) → x^y` | |
| mba-neg | `~x + 1 → -x` если в High есть `IntNeg`/`0-x` | |
| mba-mul-odd | уже в B2 `mul-pow2`; не дублировать | |

Коммутативные варианты — да, если eval зелёный. Нет `IntSLess(x-y,0)→…` (B2:
wrapping SF). Нет пакета «все Tigress» без корпуса: каждое новое имя — тест.

## 5. Opaque

Предикат, который на всех 32 состояниях оракула (и алгебраически, если дешево)
истинен или ложен — свернуть `Branch`/`If` в взятую руку, мёртвую удалить.

`trap_opaque`: `x*(x+1) % 2 == 0` всегда истинно на `int`. Алгебра по модулю 2,
не SMT. `easy-smt` / z3 **не ворота**: если нет в PATH — только алгебра.
Thorough+SMT — позже, не эта стадия, если нет z3 в CI.

Недоказанная ветка остаётся веткой (B §5.2). Мусор в живой руке не трогать.

## 6. Jump-table / BranchInd (дыра B)

`recover_cfg` обрывается на косвенном переходе. Discovery уже читает
`jump_table` / `rva_table` для затравок. G обязана: если селектор — индекс в
таблицу, лежащую в образе, слоты, указывающие **внутрь той же функции**,
становятся преемниками блока (`Cfg` и/или руки High `Switch`).

Это не «починить все `switch-*` oracle 3». Если после ребер конструкторы
`switch-*` вдруг дают 3 = 0 — записать в журнал и снять именной skip. Если нет —
skip остаётся с прежним why. Ворота G — ловушки flatten/vm/indirect, не lua.

Перекрытия (`trap_overlap`): лидер, попавший в середину инструкции, не hang;
исполняемый путь (прямой `jmp` на `+3`) в High. Dual-decode всего образа — не цель.

## 7. Unflatten

Детектор уже есть: цикл + `Switch` + состояние константами (`DiagnosticKind::Flattening`).
G сшивает руки по присваиваниям `state = const` в последовательность блоков без
диспетчера. Реальный граф `trap_flatten`: `0→3→2→5→1→4(return)`.

Результат: High без цикла по state (или с тривиальным прямым потоком). `eval_high`
на 8/32 состояниях = SSA (2′). `emit_c` компилируется, 3 = 0 vs оригинал.

Не доказали все переходы — оставить диспетчер, `done: false`, `Flattening` без
`recovered`. Не вешать «развернули в x*3+1» если не развернули (B3 тест наоборот
инвертируется только после успеха).

## 8. VM корпуса — не коммерческий VMP

`trap_vm`: байткод в `.rdata` (`PUSH 2, ADD, PUSH 3, MUL, RET` над стеком `[x]`),
диспетчер `switch (code[pc++])`. G интерпретирует байткод **конкретно** через
`vect-vir-interp` / деревья High хендлеров, с бюджетом, память = образ read-only
+ стек VM. Результат — выражение `(x+2)*3` (или эквивалент), не цикл хендлеров.

Не цель: VMProtect/Themida/commercial образцы (нет лицензии в CI). Не цель:
самомодификация, шифрованный байткод без ключа в образе — `VmDispatcher` +
`Partial`. Это H (Observed / процесс).

`trap_vm` skip оракула 3 сегодня (B4) снимается, когда 3 = 0.

## 9. Indirect

`trap_indirect`: `tbl[x & 3]` в `.rdata` — четыре указателя на `ind_a..d`.
`CallInd` с базой-таблицей в образе → `Switch`/`If` по индексу с прямыми
`Call` на слоты, **или** один `Call` с известным множеством целей в диагностике
и в C как `switch (x & 3)`.

Четыре `ind_*` уже функции (discovery по таблице). G не изобретает новые входы;
связывает вызов.

## 10. Запросы / MCP / CLI

- `deobf` как отдельный запрос не обязателен, если `high` уже зовёт ядро:
  `decompile` автоматически пробивает. Явный CLI `vectre deobf <image> <addr>`
  печатает диагностики recovered + краткий High/C — зеркало MCP.
- MCP инструмент **31** `deobf` (или документированный alias): текст = CLI.
  `docs/mcp.md`, `docs_test` 31. Не `cargo build -p vect-mcp --release`.
- `diagnostics` в `decompile`/`high`/`structure` уже есть — там `recovered`.

## 11. Тотальность и профили

Только `vect_decomp::Budget` / `Meter`. Деобф не заводит своих порогов.
Исчерпание — `Partial` + `BudgetExhausted`, уже найденное simplifications
сохраняются. Паника в `egg`/интерпе — красный.

dll/exe/sys: один PE-путь. dmp: только mapped executable ranges; нет байткода
в дампе — VM не «восстанавливает» из воздуха.

## 12. Не входит

- E UI, H процесс / hash-IAT live / delay-load исполнение / вызов из dmp / packer OEP
- Fastcall / `.pdata` / noreturn-CFG (долги B0/B1)
- comments / redo / MCP rename (долги D)
- ELF, Lua 5.5.1
- коммерческий VMProtect как ворота
- перенос правил B2 из `high_simplify`
- `easy-smt` как обязательная зависимость CI
- расширение leftover High / named 2″ / lua Goto «в ноль»

## 13. Набросок плана

1. Крейт `vect-deobf` + MBA-пакет + вызов из `high`.
2. Opaque `trap_opaque`, oracle3 = 0.
3. Jump-table successors + overlap путь + `trap_indirect` таблица.
4. Unflatten `trap_flatten`, oracle3 = 0.
5. VM `trap_vm`, oracle3 = 0.
6. CLI/MCP 31, тотальность ловушек, журнал.
