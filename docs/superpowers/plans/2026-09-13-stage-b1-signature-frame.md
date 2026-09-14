# Стадия B1 — сигнатуры и кадр стека — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Два новых запроса по функции — `frame(f)` (символьная модель SP, слоты кадра с классификацией, точки вызова) и `signature(f)` (параметры, возврат, соглашение, сохраняемые регистры, `noreturn`; первый цикличный запрос по графу вызовов) — с исполняемой проверкой кадра на корпусе и воротами «сигнатуры против PDB».

**Architecture:** Ядра — в `vect-decomp` (`abi`, `frame`, `signature`; базу не видят, вход — `&SsaFunc`), запросы — по строчке в `vect-db`. Кадр — абстрактная область над `ValueId`: «значение = SP на входе + k» (`Bottom ⊑ Known(k) ⊑ Top`), из неё — слоты `[k, k+size)`, точки вызова с их SP и исходящими аргументами, SP на каждом `Return`. Сигнатура — решётка `Unknown ⊑ Hypothesis ⊑ Confirmed` по позиции параметра: своё использование регистров и слотов на входе (подтверждено) ⊔ что кладут вызывающие (гипотеза) ⊔ что читают вызываемые из передаваемых насквозь регистров (через цикл `signature(callee)`). Цикл — `salsa` fixpoint (`cycle_fn`/`cycle_initial`) с потолком `Budget::iterations`; переполнение — последнее приближение с `BudgetExhausted`, не паника. Оракул кадра: `run_ssa` отдаёт значения всех `ValueId`, и каждое «SP + k» обязано на 8 состояниях равняться `STACK + k`. Ворота: доля совпадений сигнатур с типами процедур из PDB корпуса — число в журнал, порог — нижняя граница после первого замера.

**Tech Stack:** Rust stable 1.98, edition 2024; salsa 0.28.2 (только в `vect-db`); `pdb2 0.10.2` (TPI: `Procedure`, `ArgumentList`, `Primitive`, `Pointer`, `Class`, `Modifier`); iced `code_asm` в тестах; MSVC VS 18 для одной новой программы корпуса.

**Spec:** `docs/superpowers/specs/2026-09-13-stage-b-decompiler-design.md` (§3.1, §3.2, §4, §5.1, §9 — строка B1)

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`; воркспейсные `.workspace = true`.
- **salsa виден только в `vect-db`**; ядра базу не видят: `vect-decomp` принимает `&SsaFunc`, `&Abi`, `Budget` и ничего больше. `rayon` — нигде.
- **Тотальность (спек §5.1).** `frame` и `signature` отвечают на любую функцию корпуса и ловушек: паника = красный тест; отказ лифтера / `Err` SSA — `Partial` с `DiagnosticKind::Refusal`; исчерпание бюджета — `Partial` с `BudgetExhausted`. `catch_unwind` в воротах запрещён.
- **Бюджет — только `vect_decomp::Budget`** (профиль `Default`, пока у запросов нет `Options`): ядра тратят `Meter::spend_ops(1)` на операцию SSA и `Meter::tick()` на итерацию потока данных; своих порогов не заводят.
- **Побайтовое зеркало F**: CLI и MCP печатают одной функцией `vect-print`; `mirror_test` и `docs_test` зелёные; новый инструмент MCP = регистрация над запросом + строка в `docs/mcp.md`.
- **Существующие ворота остаются зелёными** без правок ожиданий: оракулы 1–2, корпусные ворота B0, ловушки, кэш A4, F.
- **Регистры именуются только через `Abi`** (`vect-decomp/src/abi.rs`); смещения слотов совпадают с `X86Lifter::layout()` и проверены тестом.
- **Числа — в журнал** `docs/superpowers/journals/2026-09-13-stage-b1-journal.md` (создаётся в задаче 1): каждая задача дописывает `### Задача N` — что измерено, какие рулинги приняты.
- **Каждая задача заканчивается зелёными** `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --exclude vect-db` (debug) и `cargo test -p vect-db --release`; полный debug-прогон — контролёр перед слиянием.
- **Ветка `stage-b1` в основном чекауте** (без соседних worktree); коммиты по задаче.
- **`vectre-mcp.exe --stdio` работает у пользователя** — `cargo build -p vect-mcp --release` не запускать; debug-сборка и тесты `vect-mcp` — можно.
- **Код в плане — справочный.** Судья — тесты и оракулы; API `salsa` и `pdb2` — по исходникам в `~/.cargo/registry/src/*/` (`salsa-0.28.2/tests/cycle.rs`, `pdb2-0.10.2/src/tpi/`), не по памяти.

## Что B1 даёт и чего в нём нет

Даёт: модель кадра, проверенную исполнением; сигнатуры с честной уверенностью по каждому параметру; соглашения Win64 и x86 cdecl/stdcall/fastcall; сохраняемые регистры и `noreturn`; цикличный запрос с потолком; `vectre signature|frame`, MCP `signature`/`frame`; ворота против типов PDB.

Нет: типов параметров сверх «целое/вещественное + ширина» (стадия C); `thiscall` (в корпусе нет C++; `ecx`-параметр с `ret imm` печатается как `fastcall`); vararg-вывода (PDB-вариадики судятся по фиксированной части); отслеживания SP через память (сохранённый в слот указатель кадра, прочитанный обратно, — `Top`; если корпус покажет такие функции, число — в журнал, правило — в B2); `__vectorcall`; сигнатур импортов (без базы типов их не из чего вывести).

## Порядок и измерение

Метрики B1 — в журнал: (1) оракул кадра — 0 расхождений «SP + k» на 8 состояниях по всем функциям корпуса; (2) `FrameUnbalanced` — по бинарям, с именами функций (ожидание: только динамические кадры — `__chkstk`, `and rsp,-16`, `alloca`; на ловушках — что есть); (3) сигнатуры vs PDB — по бинарям: соглашение, число параметров (подтверждённых / с гипотезами), класс возврата, строгое совпадение; пороги — нижняя граница после замера; (4) время `signature` всех функций `lua-x64-O2` и `kernel32` (release) — в журнал, без ворот (ворота скорости — B4).

## Структура файлов

```
crates/vect-decomp/Cargo.toml            # + vect-ir, rustc-hash, smallvec; dev: vect-lift, vect-analysis, vect-disasm, vect-vir-interp, iced-x86(code_asm)
crates/vect-decomp/src/lib.rs            # pub mod abi, frame, signature; doc-comment о стадиях исправлен
crates/vect-decomp/src/abi.rs            # НОВЫЙ: Abi::for_bits, Convention, имена регистров, индексы аргументов
crates/vect-decomp/src/frame.rs          # НОВЫЙ: Rel-домен, Frame/Slot/SlotKind/CallSite, analyze_frame, check_frame
crates/vect-decomp/src/signature.rs      # НОВЫЙ: Signature/Param/Return/Confidence/CallerSite, caller_site, infer_signature
crates/vect-decomp/tests/common/mod.rs   # НОВЫЙ: build(bits, asm) -> SsaFunc (после проходов), как в vect-analysis/tests
crates/vect-decomp/tests/{abi_test,frame_test,signature_test}.rs
crates/vect-vir-interp/src/ssa_run.rs    # run_ssa_values: run_ssa + значения всех ValueId
crates/vect-db/src/decomp_query.rs       # НОВЫЙ: frame, signature (cycle_fn/cycle_initial), abi_of
crates/vect-db/src/lib.rs                # mod decomp_query; pub use
crates/vect-db/tests/common/corpus.rs    # НОВЫЙ: corpus_dir/corpus_pairs/corpus_objects/module_file/Traps — вынесены из corpus_gate.rs
crates/vect-db/tests/{corpus_gate,frame_gate,signature_gate,decomp_query_test}.rs
crates/vect-symbols/src/lib.rs           # pdb_signatures: PdbSignature/PdbArg/ArgClass/PdbConvention
corpus/src/conv.c                        # НОВЫЙ: __stdcall/__fastcall/смешанные int+double/неиспользуемые/noreturn
corpus/build/conv-{x64,x86}-{Od,O1,O2}.{exe,pdb}   # xtask corpus --only conv
corpus/README.md, xtask/src/corpus.rs    # 13 программ, 82 бинаря
crates/vect-print/src/lib.rs             # signature(...), frame(...)
crates/vect-cli/src/main.rs              # vectre signature <path> <addr>, vectre frame <path> <addr>
crates/vect-mcp/src/tools/{mod.rs,args.rs}, docs/mcp.md, tests/{mirror_test,docs_test,tools_test}.rs
docs/superpowers/journals/2026-09-13-stage-b1-journal.md
```

---

### Task 1: `Abi` — соглашения как данные, имена регистров

**Files:**
- Create: `crates/vect-decomp/src/abi.rs`
- Modify: `crates/vect-decomp/Cargo.toml`, `crates/vect-decomp/src/lib.rs`
- Create: `crates/vect-decomp/tests/abi_test.rs`, `docs/superpowers/journals/2026-09-13-stage-b1-journal.md`

**Interfaces:**
- Consumes: `vect_ir::Varnode` (`Varnode::reg(offset, size)`), `vect_lift::x86::regfile` (dev-only, для теста совпадения слотов).
- Produces:
  ```rust
  pub enum Convention { Win64, Cdecl, Stdcall, Fastcall, Unknown }   // Copy, Debug, PartialEq, Eq, Hash
  pub struct Abi {
      pub bits: u32,
      pub ptr: u16,                          // 8 | 4
      pub sp: Varnode,                       // reg[32]:8
      pub fp: Varnode,                       // reg[40]:8
      pub int_args: &'static [Varnode],      // Win64: rcx rdx r8 r9; x86: пусто
      pub fastcall_args: &'static [Varnode], // x86: ecx edx (как слоты reg[8]:8, reg[16]:8); Win64: пусто
      pub float_args: &'static [Varnode],    // Win64: xmm0..xmm3; x86: пусто
      pub ret_int: Varnode,                  // reg[0]:8
      pub ret_hi: Option<Varnode>,           // x86: reg[16]:8 (edx для long long); Win64: None
      pub ret_float: Option<Varnode>,        // Win64: xmm0; x86: None (st(0) не моделируется)
      pub shadow: i64,                       // Win64: 32; x86: 0
      pub nonvolatile: &'static [Varnode],   // Win64: rbx rbp rsi rdi r12 r13 r14 r15 xmm6..xmm15; x86: ebx ebp esi edi
  }
  impl Abi {
      pub fn for_bits(bits: u32) -> Abi;                     // panics на bits ∉ {32, 64} — как disassembler()
      pub fn name(&self, slot: Varnode) -> Option<&'static str>; // "rcx"/"ecx" по bits; xmm — "xmm3"; флаги/rip — None
      pub fn is_nonvolatile(&self, slot: Varnode) -> bool;
      /// Смещение слота кадра для позиционного стекового аргумента `index` (0-based по всей сигнатуре).
      pub fn stack_arg_offset(&self, conv: Convention, index: usize) -> Option<i64>;
      /// Индекс аргумента по смещению слота кадра выше адреса возврата, если это аргумент.
      pub fn stack_arg_index(&self, conv: Convention, offset: i64) -> Option<usize>;
  }
  pub const RAX: Varnode; RCX; RDX; RBX; RSP; RBP; RSI; RDI; R8; R9; R10; R11; R12; R13; R14; R15;  // reg(n*8, 8)
  pub fn xmm(n: u8) -> Varnode;                                                                   // reg(256 + 16n, 16)
  ```
  `stack_arg_offset`: Win64 — `index < 4 → None` (регистр), иначе `Some(8 + 32 + 8*(index-4))`; Cdecl/Stdcall — `Some(4 + 4*index)`; Fastcall — `index < 2 → None`, иначе `Some(4 + 4*(index-2))`; Unknown — как Cdecl на x86 и как Win64 на x64. `stack_arg_index` — обратная функция (`offset` кратно `ptr`, `≥ ptr`; на Win64 `8..40` — домашние слоты регистровых параметров: `Some((offset-8)/8)`).

- [ ] **Step 1: Cargo.toml `vect-decomp`** — добавить `vect-ir.workspace = true`, `rustc-hash.workspace = true`, `smallvec.workspace = true`; `[dev-dependencies]`: `vect-lift`, `vect-analysis`, `vect-disasm`, `vect-vir-interp` (все `.workspace = true`), `iced-x86 = { workspace = true, features = ["code_asm"] }`.

- [ ] **Step 2: Тест на совпадение слотов с лифтером** — `crates/vect-decomp/tests/abi_test.rs`:

```rust
use vect_decomp::abi::{Abi, Convention, RCX, RSP, xmm};
use vect_lift::x86::regfile;

#[test]
fn every_abi_register_is_a_slot_of_the_lifter_layout() {
    let layout = regfile::layout();
    for bits in [32, 64] {
        let abi = Abi::for_bits(bits);
        let all = abi
            .int_args.iter().chain(abi.fastcall_args).chain(abi.float_args).chain(abi.nonvolatile)
            .copied()
            .chain([abi.sp, abi.fp, abi.ret_int])
            .chain(abi.ret_hi)
            .chain(abi.ret_float);
        for vn in all {
            assert_eq!(layout.slot_of(vn), Some(vn), "{bits}: {vn} is not a whole slot");
        }
    }
    assert_eq!(xmm(3), regfile::xmm(3));
    assert_eq!(RSP, regfile::varnode_of(iced_x86::Register::RSP).unwrap());
    assert_eq!(RCX, regfile::varnode_of(iced_x86::Register::RCX).unwrap());
}

#[test]
fn names_follow_the_bitness() {
    assert_eq!(Abi::for_bits(64).name(RCX), Some("rcx"));
    assert_eq!(Abi::for_bits(32).name(RCX), Some("ecx"));
    assert_eq!(Abi::for_bits(64).name(xmm(5)), Some("xmm5"));
    assert_eq!(Abi::for_bits(64).name(regfile::CF), None);
}

#[test]
fn stack_argument_offsets_round_trip() {
    let win = Abi::for_bits(64);
    assert_eq!(win.stack_arg_offset(Convention::Win64, 3), None);
    assert_eq!(win.stack_arg_offset(Convention::Win64, 4), Some(40));
    assert_eq!(win.stack_arg_index(Convention::Win64, 48), Some(5));
    assert_eq!(win.stack_arg_index(Convention::Win64, 16), Some(1)); // домашний слот rdx
    assert_eq!(win.stack_arg_index(Convention::Win64, 0), None);     // адрес возврата
    let x86 = Abi::for_bits(32);
    assert_eq!(x86.stack_arg_offset(Convention::Cdecl, 2), Some(12));
    assert_eq!(x86.stack_arg_offset(Convention::Fastcall, 1), None);
    assert_eq!(x86.stack_arg_offset(Convention::Fastcall, 2), Some(4));
    assert_eq!(x86.stack_arg_index(Convention::Fastcall, 8), Some(3));
    assert_eq!(x86.stack_arg_index(Convention::Cdecl, 6), None);     // не кратно ptr
}
```

- [ ] **Step 3: Запустить — не компилируется** (`cargo test -p vect-decomp --test abi_test`).

- [ ] **Step 4: Реализовать `abi.rs`** — константы через `Varnode { space: Space::Register, offset, size }` (`Varnode::reg` не `const fn` — проверить; если нет, объявить константы литералом структуры). Таблицы `WIN64_INT_ARGS: [Varnode; 4]`, `WIN64_FLOAT_ARGS`, `WIN64_NONVOLATILE` (8 общих + xmm6..15 = 18), `X86_FASTCALL_ARGS`, `X86_NONVOLATILE` — `static`. Имена: общие регистры по индексу `offset / 8` — таблица `["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8",…,"r15"]` для 64 и `["eax",…,"edi"]` для 32 (индексы 8..15 на x86 — `None`); xmm — `"xmm{n}"` через `Box::leak`? **Нет**: вернуть `&'static str` из статической таблицы `XMM_NAMES: [&str; 16]`.

- [ ] **Step 5: `lib.rs`** — `pub mod abi;` и исправить модульный комментарий: «B1 добавит `signature` и `frame`, B2 — `high`, B3 — `structure`, B4 — `decompile`» (сейчас там неверный порядок).

- [ ] **Step 6: Журнал** — создать `docs/superpowers/journals/2026-09-13-stage-b1-journal.md` с шапкой (цель B1, метрики из раздела «Порядок и измерение») и `### Задача 1`.

- [ ] **Step 7: Тесты зелёные, ворота задачи, коммит** `feat(decomp): Abi — соглашения Win64 и x86 как данные, имена регистров`.

---

### Task 2: `frame` — символьный SP и слоты кадра

**Files:**
- Create: `crates/vect-decomp/src/frame.rs`, `crates/vect-decomp/tests/common/mod.rs`, `crates/vect-decomp/tests/frame_test.rs`
- Modify: `crates/vect-decomp/src/lib.rs`

**Interfaces:**
- Consumes: `Abi` (задача 1); `SsaFunc`, `SsaOp`, `Operand`, `Origin`, `Location`, `OpCode` из `vect_ir`; `Budget`, `Meter`, `Partial`, `Diagnostic`, `DiagnosticKind::{FrameUnbalanced, BudgetExhausted}`.
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum Rel { Bottom, Known(i64), Top }
  impl Rel { pub fn join(self, other: Rel) -> Rel; }   // Bottom нейтрален; Known(a)⊔Known(b) = Known при a==b, иначе Top

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Frame {
      /// По индексу `ValueId`: значение == SP на входе + k.
      pub rel: Vec<Rel>,
      /// По возрастанию `offset`, не пересекаются.
      pub slots: Vec<Slot>,
      /// По адресу `Call`/`CallInd`.
      pub calls: Vec<CallSite>,
      /// SP после каждого `Return` (адрес операции, `Rel` версии SP после снятия адреса возврата).
      pub returns: Vec<(u64, Rel)>,
      /// `ret imm` — `imm`; `ret` — 0; `None` — в функции нет `Return`.
      pub purge: Option<u32>,
      /// Все `returns` — `Known(ptr + purge)` и все адреса `Load`/`Store` через SP-производные — `Known`.
      pub balanced: bool,
  }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Slot { pub offset: i64, pub size: u32, pub kind: SlotKind, pub reads: u32, pub writes: u32 }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum SlotKind {
      ReturnAddress,
      /// Позиционный аргумент (индекс по всей сигнатуре: на Win64 стековые начинаются с 4).
      Arg { index: usize },
      /// Домашний слот регистрового параметра Win64 (`[rsp+8+8i]` при входе).
      Home { index: usize },
      /// Все записи — `Origin::Entry` неволатильного регистра `reg`.
      Saved { reg: Varnode },
      /// Запись `IntXor(Load(Const), SP+k)` — `__security_cookie ^ rsp`.
      Cookie,
      /// Только пишется, и лежит в области исходящих аргументов какой-то точки вызова.
      Outgoing,
      Local,
  }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct CallSite {
      pub at: u64,
      /// SP **до** сдвига на адрес возврата, относительно входа (`Known` → значение; иначе `None`).
      pub sp: Option<i64>,
      pub target: Option<u64>,          // Call: константа; CallInd: None
      /// Стековые аргументы, записанные в `[sp + shadow + ptr*i]` где-либо в функции (index — позиционный).
      pub stack_args: Vec<StackArg>,
      /// x86: `add esp, N` — первая запись SP после вызова (не считая `rsp += ptr` построителя, у него `addr == at`); иначе 0.
      pub cleanup: u32,
  }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub struct StackArg { pub index: usize, pub size: u16 }

  pub fn analyze_frame(ssa: &SsaFunc, abi: &Abi, budget: Budget) -> Partial<Frame>;
  /// Значения `ValueId` из `run_ssa_values` против `rel`: несовпадения «SP + k».
  pub fn check_frame(frame: &Frame, values: &[Option<u128>], entry_sp: u64, bits: u32) -> Vec<FrameMismatch>;
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct FrameMismatch { pub value: ValueId, pub expected: u64, pub actual: u64 }
  ```

**Алгоритм `analyze_frame`** (записать в модульный комментарий):

1. `rel[v] = Bottom` для всех; для `Origin::Entry` со `Location::Slot(abi.sp)` — `Known(0)`; остальные `Entry` и все `Origin::Call` — `Top`.
2. Итерации по блокам в порядке `ssa.blocks` (RPO не нужен: до неподвижной точки, `meter.tick()` на итерацию; при `Err` — остановиться, `Partial` с `BudgetExhausted`). В блоке: φ — `join` по аргументам; операции (`meter.spend_ops(1)`) — правило по коду:
   - `Copy` → `rel(in0)`;
   - `IntAdd(v, Const c)`/`IntAdd(Const c, v)` → `Known(k + sext(c))`; `IntSub(v, Const c)` → `Known(k − sext(c))`; `sext` — по `size` константы (`c` в 4 байта `0xFFFF_FFF8` → −8);
   - `SubPiece(v, Const 0)` при `out.size == abi.ptr` → `rel(v)` (x86: чтение `esp` из 8-байтового слота);
   - `Piece(hi, lo)` при `lo.size == abi.ptr` → `rel(lo)` (x86: запись `esp` обратно в слот);
   - `IntZExt(v)`/`IntSExt(v)` при `in.size == abi.ptr` → `rel(v)`;
   - всё остальное с выходом → `Top`. Операнды-константы — не кадр (константа не `ValueId`).
   **Потеря SP**: операция или φ с выходом в `Location::Slot(abi.sp)`, чей `rel` стал `Top` (после `and rsp, -16`, `sub rsp, rax`, `mov rsp, <Top>`, расходящейся φ) — диагностика `FrameUnbalanced` по адресу операции (у φ — начало блока) с сообщением `"SP неизвестен после …"`, один раз на значение; `done = false`. Записи в другие слоты, ставшие `Top`, не диагностируются (арифметика над указателем кадра — обычное дело).
   Изменение `rel` какого-либо значения = ещё одна итерация.
3. Один проход по операциям для сбора: `Load`/`Store` с адресом `Operand::Value(a)` и `rel[a] == Known(k)` — доступ `(k, size, read|write, stored: Option<ValueId>)`; **кроме** `Store` с `addr`, равным `addr` идущего следом `Call`/`CallInd` (адрес возврата, который кладёт сам вызов, — не слот функции). Адрес `Top` — «не кадр», доступ не записывается.
4. `Return`: SP **до** `ret` — `rel` версии SP, которую читает `Copy`/`Load` адреса возврата с `addr == addr(Return)` (временная `t = sp` из Low или, после протяжки копий, сама версия SP); SP **после** — `rel` последней операции блока перед `Return` с выходом в `Location::Slot(abi.sp)` и тем же `addr` (на x86 это `Piece`). `step = after − before`, `purge = step − ptr` при обоих `Known`. `returns.push((addr, after))`. `purge` — от первого `Return` с известным шагом; `None`, если такого нет. Разные `purge` у разных `Return` — `FrameUnbalanced` («разные `ret imm`»). `balanced &= after == Known(ptr + purge)` для каждого `Return` (при `purge == None` — `false`); `Top`/`Bottom` на выходе — `FrameUnbalanced` по адресу `Return`, `"SP на выходе неизвестен"`.
5. `Call`/`CallInd`: `Store` с `addr == op.addr` перед вызовом (адрес возврата) — `rel(адрес) = Known(x)` → `sp = Some(x + ptr)`; `cleanup`: `pop` — первая после вызова операция с выходом в слот SP и `addr == op.addr` (построитель: `rsp += ptr`; на x86 — `Piece`), `next` — первая после неё операция того же блока с выходом в слот SP и `addr != op.addr`; `cleanup = rel(next) − rel(pop)`, если оба `Known` и разность `> 0`, иначе 0 (`sub esp`/`push` под следующий вызов дают отрицательную — 0; на Win64 всегда 0).
6. Слоты: объединить пересекающиеся интервалы доступов (union-find по интервалам, отсортированным по началу) — `Slot { offset, size, reads, writes }`; `kind` по первому подошедшему правилу:
   `offset == 0 && size == ptr` → `ReturnAddress`; `offset ≥ ptr` → `abi.stack_arg_index(Convention::Win64|Cdecl по bits, offset)`: на Win64 `offset ∈ [8, 40)` → `Home{index}`, иначе `Arg{index}` (x86 — `Arg`; для `Fastcall` индексы пересчитает `signature`, у кадра соглашение неизвестно — записать это в комментарий); все записи слота — `Store` значения с `Origin::Entry` и `Location::Slot(r)` при `abi.is_nonvolatile(r)` (и `reads`/`writes` любые) → `Saved{reg: r}`; хотя бы одна запись — значение, определённое `IntXor(a, b)`, где один операнд — `Load` с адресом `Operand::Const` (глобал) и другой — `Known` → `Cookie`; `reads == 0` и `∃ CallSite c: c.sp = Some(x)`, `offset ≥ x + abi.shadow` и `offset < x + abi.shadow + 8*ptr` (не больше восьми исходящих) → `Outgoing`; иначе `Local`.
   `stack_args` каждой точки вызова: слоты (любого рода, кроме `ReturnAddress`) с `offset ∈ [x + shadow, x + shadow + 8*ptr)`, `writes > 0`: `index = (offset − x − shadow)/ptr + (Win64 ? 4 : 0)`, `size = slot.size as u16`.
7. `Partial::complete(frame)`, если `balanced` и бюджет цел; иначе `done = false` с накопленными диагностиками.

**`check_frame`**: для каждого `v` с `rel == Known(k)` и `values[v] == Some(x)`: `expected = entry_sp.wrapping_add(k as u64) & mask(bits)`, `actual = (x as u64) & mask`, где `mask(32) = 0xFFFF_FFFF`, `mask(64) = !0`; несовпадение — в вектор.

- [ ] **Step 1: Помощник сборки SSA из ассемблера** — `crates/vect-decomp/tests/common/mod.rs` (`#![allow(dead_code)]`), как в `crates/vect-analysis/tests/ssa_call_test.rs` (`Slice`, `ORIGIN = 0x1_4000_1000`, `build`), но с прогоном проходов — запросы `vect-db` отдают ядрам `vir_ssa` после `run_passes`:

```rust
pub fn build(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(bits).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(bits);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}
pub fn budget() -> Budget { Budget::for_profile(Profile::Default) }
```

- [ ] **Step 2: Падающие тесты** — `crates/vect-decomp/tests/frame_test.rs`:

```rust
mod common;
use common::{build, budget};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RBX, RCX, RDX};
use vect_decomp::frame::{Rel, SlotKind, StackArg, analyze_frame};
use vect_decomp::DiagnosticKind;
use vect_ir::OpCode;

fn slot_kinds(f: &vect_decomp::frame::Frame) -> Vec<(i64, u32, SlotKind)> {
    f.slots.iter().map(|s| (s.offset, s.size, s.kind)).collect()
}

/// Win64 /Od-пролог: `mov [rsp+8], rcx; mov [rsp+16], rdx; push rbx; sub rsp, 32; mov ebx, [rsp+48]; mov [rsp+24], ebx; add rsp, 32; pop rbx; ret`
#[test]
fn win64_home_saved_local_and_a_balanced_exit() {
    let ssa = build(64, |a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.push(rbx)?;
        a.sub(rsp, 32)?;
        a.mov(ebx, dword_ptr(rsp + 48))?;   // = [entry+8]: домашний слот rcx, чтение
        a.mov(dword_ptr(rsp + 24), ebx)?;   // = [entry-16]: локальная
        a.add(rsp, 32)?;
        a.pop(rbx)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert_eq!(f.purge, Some(0));
    assert!(f.balanced);
    assert_eq!(f.returns.len(), 1);
    assert_eq!(f.returns[0].1, Rel::Known(8));
    assert_eq!(
        slot_kinds(&f),
        vec![
            (-16, 4, SlotKind::Local),
            (-8, 8, SlotKind::Saved { reg: RBX }),
            (0, 8, SlotKind::ReturnAddress),
            (8, 8, SlotKind::Home { index: 0 }),
            (16, 8, SlotKind::Home { index: 1 }),
        ]
    );
    let home0 = f.slots.iter().find(|s| s.offset == 8).unwrap();
    assert_eq!((home0.reads, home0.writes), (1, 1));
}

/// x86 cdecl с ebp-кадром: `push ebp; mov ebp, esp; sub esp, 8; mov eax, [ebp+8]; mov [ebp-4], eax; mov esp, ebp; pop ebp; ret`
#[test]
fn x86_ebp_frame_reads_an_argument_through_ebp() {
    let ssa = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(ebp + 8))?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(32), budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let f = p.value;
    assert_eq!(f.purge, Some(0));
    assert_eq!(f.returns[0].1, Rel::Known(4));
    assert_eq!(
        slot_kinds(&f),
        vec![
            (-8, 4, SlotKind::Local),
            (-4, 4, SlotKind::Saved { reg: vect_decomp::abi::RBP }),
            (0, 4, SlotKind::ReturnAddress),
            (4, 4, SlotKind::Arg { index: 0 }),
        ]
    );
}

/// `ret 8` — purge 8 и выход `Known(12)`.
#[test]
fn x86_ret_imm_is_the_purge() {
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(esp + 8))?;
        a.ret_1(8)
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert_eq!(f.purge, Some(8));
    assert!(f.balanced);
    assert_eq!(f.returns[0].1, Rel::Known(12));
    assert!(f.slots.iter().any(|s| s.kind == SlotKind::Arg { index: 1 } && s.offset == 8));
}

/// Win64: `sub rsp, 40; mov ecx, 1; mov [rsp+32], r9d; call rbx; add rsp, 40; ret` — точка вызова: sp = -40, пятый аргумент.
#[test]
fn win64_call_site_sees_its_sp_and_a_fifth_stack_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.mov(dword_ptr(rsp + 32), r9d)?;
        a.call(rbx)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert!(f.balanced);
    assert_eq!(f.calls.len(), 1);
    let c = &f.calls[0];
    assert_eq!(c.sp, Some(-40));
    assert_eq!(c.target, None);
    assert_eq!(c.cleanup, 0);
    assert_eq!(c.stack_args, vec![StackArg { index: 4, size: 4 }]);
    assert!(f.slots.iter().any(|s| s.offset == -8 && s.kind == SlotKind::Outgoing));
}

/// x86 cdecl-вызов: `push 2; push 1; call rel; add esp, 8; ret` — два стековых аргумента и cleanup 8.
#[test]
fn x86_pushes_are_outgoing_arguments_and_add_esp_is_the_cleanup() {
    let ssa = build(32, |a| {
        let mut callee = a.create_label();
        a.push(2)?;
        a.push(1)?;
        a.call(callee)?;
        a.add(esp, 8)?;
        a.ret()?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(32), budget()).value;
    assert!(f.balanced, "{:?}", f.returns);
    let c = &f.calls[0];
    assert_eq!(c.sp, Some(-8));
    assert!(c.target.is_some());
    assert_eq!(c.cleanup, 8);
    assert_eq!(c.stack_args, vec![StackArg { index: 0, size: 4 }, StackArg { index: 1, size: 4 }]);
}

/// `and rsp, -16` делает SP неизвестным: диагностика, `balanced == false`, но ответ есть.
#[test]
fn aligning_the_stack_is_reported_not_refused() {
    let ssa = build(64, |a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.and(rsp, -16)?;
        a.mov(qword_ptr(rsp), rcx)?;
        a.mov(rsp, rbp)?;
        a.pop(rbp)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    // Выход через rbp известен — сбалансирован; но запись `[rsp]` после `and` — не слот.
    assert!(p.value.balanced);
    assert_eq!(p.value.returns[0].1, Rel::Known(8));
    assert!(!p.value.slots.iter().any(|s| s.kind == SlotKind::Local));
    // Запись в rsp, потерявшая смещение (`and rsp, -16`): FrameUnbalanced по адресу `and`.
    let and_addr = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::IntAnd).unwrap().addr;
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced && d.addr == and_addr), "{:?}", p.diagnostics);
    assert!(!p.done);
}

/// Цикл с push без pop на одном из путей: φ по SP расходится → Top → Unbalanced.
#[test]
fn a_loop_that_pushes_without_popping_is_unbalanced() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        a.set_label(&mut top)?;
        a.push(rax)?;
        a.dec(ecx)?;
        a.jnz(top)?;
        a.ret()
    });
    let p = analyze_frame(&ssa, &Abi::for_bits(64), budget());
    assert!(!p.value.balanced);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced));
}

/// Канарейка: `mov rax, [cookie]; xor rax, rsp; mov [rsp+0x20], rax`.
#[test]
fn a_security_cookie_store_is_classified() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x38)?;
        a.mov(rax, qword_ptr(0x1_4001_0000u64))?;
        a.xor(rax, rsp)?;
        a.mov(qword_ptr(rsp + 0x20), rax)?;
        a.add(rsp, 0x38)?;
        a.ret()
    });
    let f = analyze_frame(&ssa, &Abi::for_bits(64), budget()).value;
    assert!(f.slots.iter().any(|s| s.kind == SlotKind::Cookie && s.offset == -0x18), "{:?}", slot_kinds(&f));
}

/// Бюджет: одна операция на весь кадр — BudgetExhausted, ответ частичный.
#[test]
fn an_exhausted_budget_is_a_diagnostic_not_a_panic() {
    let ssa = build(64, |a| { a.sub(rsp, 8)?; a.add(rsp, 8)?; a.ret() });
    let tiny = vect_decomp::Budget { ops: 1, ..budget() };
    let p = analyze_frame(&ssa, &Abi::for_bits(64), tiny);
    assert!(!p.done);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted));
}
```

Ожидания по смещениям в тестах — расчётные; если ассемблер или лифтер дают иную, но верную картину (например, `mov ebx,[rsp+48]` читает 4 байта → слот `(8, 4, Home{0})` вместо `(8, 8, …)` при объединении с 8-байтовой записью — объединение даёт `(8, 8)`), править тест **с объяснением в отчёте**, а не ядро под тест.

- [ ] **Step 3: Запустить — не компилируется.**

- [ ] **Step 4: Реализовать `frame.rs`** по алгоритму выше. Ограничения реализации: без `unwrap` на индексах `ValueId` чужой функции (индексы — из `ssa.values`); `rel: Vec<Rel>` длины `ssa.values.len()`; φ-джойн и операции — в одном цикле `loop { changed = false; …; if !changed { break } }` с `meter.tick()?` в начале каждой итерации; `Result<_, Exhausted>` внутри, наружу — `Partial`.

- [ ] **Step 5: Тесты зелёные; `check_frame` покрыть в задаче 3** (нужен `run_ssa_values`). Ворота задачи. Коммит `feat(decomp): frame — символьный SP, слоты кадра, точки вызова`.

---

### Task 3: Оракул кадра — `run_ssa_values`, запрос `frame`, ворота на корпусе

**Files:**
- Modify: `crates/vect-vir-interp/src/ssa_run.rs`
- Create: `crates/vect-db/src/decomp_query.rs` (пока только `frame` и `abi_of`), `crates/vect-db/tests/common/corpus.rs`, `crates/vect-db/tests/frame_gate.rs`
- Modify: `crates/vect-db/src/lib.rs`, `crates/vect-db/Cargo.toml` (+ `vect-decomp.workspace = true`), `crates/vect-db/tests/corpus_gate.rs` (использует `common::corpus`)

**Interfaces:**
- Consumes: `analyze_frame`, `check_frame` (задача 2); `seed_machine`, `ImageMap`, `STACK`, `FUEL` из `vect_analysis::oracle2`; `states::states()`.
- Produces:
  ```rust
  // vect-vir-interp
  impl Machine {
      /// То же, что `run_ssa`, плюс значения всех `ValueId` на момент остановки (`None` — не вычислялось).
      pub fn run_ssa_values(&mut self, f: &SsaFunc, entry: u64, exit: u64, fuel: usize)
          -> (Result<Stop, InterpError>, Vec<Option<u128>>);
  }
  // vect-db
  pub fn abi_of(db: &dyn Db, img: ImageInput) -> Abi;   // не запрос: Abi::for_bits(bits)
  #[salsa::tracked(returns(ref))]
  pub fn frame<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Frame>;
  ```
  `frame`: `vir_ssa(f)` → `Err(e)` → `Partial::partial(Frame::empty(), Diagnostic { kind: Refusal, addr: entry, message: e.to_string() })`; лифтер с отказами (`vir_low(f).is_complete() == false`) — то же с текстом первого отказа; иначе `analyze_frame(ssa, &abi_of(db, img), Budget::for_profile(Profile::Default))`. `Frame::empty()` — `rel` пуст, `balanced: false`, `purge: None` (добавить в `frame.rs`).
- `tests/common/corpus.rs` — перенести из `corpus_gate.rs` без изменений `corpus_dir`, `corpus_pairs`, `corpus_objects`, `module_file`, `Traps` (сделать `pub`, `Traps::found()` тоже); `corpus_gate.rs` — `mod common; use common::corpus::*;`.

- [ ] **Step 1: `run_ssa_values`** — вынести тело `run_ssa` в `fn run_ssa_inner(&mut self, …) -> (Result<Stop, InterpError>, Vec<Option<u128>>)`, где `vals` возвращается при любом исходе (и при `Err`: то, что успело вычислиться, — значения на момент отказа); `run_ssa` = `.0`. Тест в `crates/vect-vir-interp/tests/ssa_run_test.rs`: у функции `mov rax, 5; ret` значение выхода операции `Copy`/`IntZExt` в `rax` — `Some(5)`, а `Entry`-значения — `Some(seed)`; результат `Stop` совпадает с `run_ssa`.

- [ ] **Step 2: `check_frame` в `frame_test.rs`** — для `win64_home_saved_local_and_a_balanced_exit`: `seed_machine(&states()[0], 64, None)`, `run_ssa_values(&ssa, ORIGIN, end, 5000)`, `check_frame(&frame, &values, STACK, 64)` пуст; **мутация**: `frame.rel[v] = Known(k + 8)` для первого `Known` — `check_frame` возвращает ровно одно несовпадение с `expected == STACK + k + 8`.

- [ ] **Step 3: Запрос `frame`** — `decomp_query.rs` с модульным комментарием («по строчке на ядро», как `queries.rs`), `lib.rs`: `mod decomp_query; pub use decomp_query::{abi_of, frame};` и абзац в доке крейта. Тест `crates/vect-db/tests/decomp_query_test.rs`: на `calls-x64-Od.exe` из корпуса (`common::corpus`) `frame` функции `two` (адрес — из PDB по имени, как `Traps::addr`) сбалансирован, `purge == Some(0)`, есть `Home{0}` и `Home{1}`; на `traps-x64-Od.exe` `frame(trap_callpop)` отвечает без паники (`done` — что есть, записать в отчёт).

- [ ] **Step 4: Ворота кадра** — `crates/vect-db/tests/frame_gate.rs`:

```rust
//! Оракул кадра: каждое «SP + k» из `frame` равно `STACK + k` при исполнении
//! SSA на 8 состояниях — по всем функциям корпуса из PDB. И перечень
//! `FrameUnbalanced` по бинарям: ожидание — только динамические кадры.

mod common;
use common::corpus::*;

const STATES: usize = 8;

/// Верхняя граница числа несбалансированных функций корпуса (модули корпуса, не CRT) на бинарь.
/// Заполняется первым замером; регресс — красный.
const UNBALANCED_CEILING: &[(&str, usize)] = &[/* ("conv-x86-O2.exe", 0), … */];

#[test]
fn every_frame_relative_value_is_sp_plus_k_when_executed() {
    for (exe, pdb) in corpus_pairs() {
        // … открыть, truth = процедуры модулей корпуса (как в corpus_gate);
        // для каждой: f = Function::new; let fr = frame(&db, img, f); if fr.value.rel.is_empty() { continue }
        // let ssa = vir_ssa(..).as_ref().unwrap(); let lifted = vir_low(..);
        // for st in &states()[..STATES] { let mut m = seed_machine(st, bits, Some(image_map(&db, img)));
        //   let (_, values) = m.run_ssa_values(ssa, lifted.entry, lifted.end, FUEL);
        //   let bad = check_frame(&fr.value, &values, STACK, bits); assert!(bad.is_empty(), "{name} {addr:#x}: {bad:?}"); }
        // считать unbalanced по diagnostics FrameUnbalanced; eprintln! имена; сверить с UNBALANCED_CEILING (нет записи → 0).
    }
}
```
`FUEL` — `vect_analysis::oracle2::FUEL`. Функции, где `run_ssa_values` вернул `Err` (страница, деление), всё равно сверяются по тем значениям, что есть (`None` пропускаются). Печать по бинарю: `functions N, checked values M, unbalanced K: [имена]`.

- [ ] **Step 5: Прогнать `cargo test -p vect-db --release --test frame_gate`**; расхождения оракула — **ошибки ядра кадра, чинить в `frame.rs`** (типичные: знак константы у `IntAdd` с 4-байтовой константой на x86; `Piece`/`SubPiece` не пропущены; `lea` через `IntAdd` двух значений). Числа `unbalanced` и имена — в отчёт и `UNBALANCED_CEILING`; если среди несбалансированных есть функции без динамического кадра (не `__chkstk`, не `alloca`, не `and rsp`) — это дефект ядра: чинить, а не поднимать потолок. Ловушки (`traps-*`) — только печать.

- [ ] **Step 6: Журнал `### Задача 3`** (числа), ворота задачи, коммит `feat(db): frame как запрос, оракул кадра на корпусе`.

---

### Task 4: `signature` — ядро вывода сигнатуры

**Files:**
- Create: `crates/vect-decomp/src/signature.rs`, `crates/vect-decomp/tests/signature_test.rs`
- Modify: `crates/vect-decomp/src/lib.rs`

**Interfaces:**
- Consumes: `Abi`, `Convention`, `Frame`, `SlotKind`, `CallSite`, `Rel`; `SsaFunc::{uses_of, call_results}`, `SsaBlock::live_out_candidates`, `Origin`.
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
  pub enum Confidence { Unknown, Hypothesis, Confirmed }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum ValueKind { Int, Float }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum ParamLoc { Reg(Varnode), Stack { offset: i64 } }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Param { pub index: usize, pub loc: ParamLoc, pub kind: ValueKind, pub size: u16, pub confidence: Confidence }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub struct Return { pub kind: ValueKind, pub size: u16, pub confidence: Confidence }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Signature {
      pub convention: Convention,
      pub convention_confidence: Confidence,
      pub params: Vec<Param>,          // по index, без пропусков (0..n)
      pub ret: Option<Return>,         // None — void (гипотеза)
      pub purge: u32,
      pub preserved: Vec<Varnode>,     // неволатильные, чьё значение на каждом Return — входное (напрямую или из Saved-слота)
      pub noreturn: bool,
      pub confidence: Confidence,      // min по params/convention; Unknown у bottom
  }
  impl Signature {
      pub fn bottom(abi: &Abi) -> Self;   // Unknown-соглашение (Win64 на 64 бит — сразу Confirmed), params пуст, ret None, purge 0, preserved пуст, noreturn false
      pub fn count(&self) -> usize;              // params.len()
      pub fn confirmed_count(&self) -> usize;    // 1 + max index среди Confirmed, или 0
  }
  /// Что вызывающий кладёт в одной точке вызова и что читает после неё.
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct CallerSite {
      pub caller: u64,
      pub at: u64,
      pub placed: Vec<(usize, ValueKind)>,   // позиционные индексы, определённые в вызывающем (не Entry)
      pub cleanup: u32,
      pub ret_used: Option<ValueKind>,       // Call-значение rax/xmm0 этого вызова читает операция (uses_of > 0)
  }
  pub fn caller_site(ssa: &SsaFunc, frame: &Frame, abi: &Abi, at: u64) -> Option<CallerSite>;  // None — нет Call по адресу
  pub fn infer_signature(
      ssa: &SsaFunc, frame: &Frame, abi: &Abi,
      callees: &[(u64, &Signature)],     // (адрес Call в этой функции, сигнатура цели) — только прямые вызовы
      callers: &[CallerSite],
      budget: Budget,
  ) -> Partial<Signature>;
  /// Версии слота `slot`, достигающие операции `op_index` блока `block` (объединение по предшественникам, φ, записи в блоке до операции; после Call — его Call-значения).
  pub fn reaching_versions(ssa: &SsaFunc, block: BlockId, op_index: usize, slot: Varnode) -> SmallVec<[ValueId; 2]>;
  ```

**Правила `infer_signature`** (в модульный комментарий):

*Использование на входе.* `entry_used(r)`: `Entry`-значение слота `r` читает хотя бы одна операция или φ, **кроме** `Store` в слот кадра рода `Saved{reg: r}` (сохранение callee-saved — не использование). Считать через обход `ops`/`phis` (не `uses_of`, он не отличает Store в Saved).

*Собственные свидетельства (Confirmed).* Win64: `int_args[i]` использован → `(i, Int)`; `float_args[i]` → `(i, Float)`; оба на одном `i` → `Int` без диагностики (измеряемая неоднозначность — в отчёт и журнал). Стек: слоты `Arg{index}` с `reads > 0` → `(index, Int)`; `Home{index}` с `reads > 0` → `(index, Int)` (чтение домашнего слота = использование параметра). x86: `Arg{index}` с `reads > 0`, индекс пересчитать по соглашению (`abi.stack_arg_index(conv, offset)`) **после** определения соглашения; `fastcall_args[i]` использован → `(i, Int)`.

*От вызываемых (через цикл).* Для каждого `(at, sig_g)`: для параметра `p` из `sig_g.params` с `loc == Reg(r)`: если среди `reaching_versions(at, r)` есть значение с `Origin::Entry` и `r` — аргументный регистр этой функции с индексом `j` (тот же регистр ⇒ тот же индекс на Win64; на x86 fastcall — тот же), то `(j, p.kind, min(p.confidence, Confirmed))`. Иначе ничего.

*От вызывающих (Hypothesis).* Каждый `placed` из `callers` → `(index, kind, Hypothesis)`.

*Слияние.* По индексу: уверенность — максимум; `kind` — от свидетельства с большей уверенностью (при равенстве — первое). Пропуски `i < max_index` заполняются `Hypothesis`, `Int`. `loc`: `abi.stack_arg_offset(conv, i)` → `Stack{offset}`, иначе регистр по `kind` (`int_args[i]`/`float_args[i]`; x86 fastcall — `fastcall_args[i]`). `size`: для `Stack` — размер слота `frame.slots` с этим `offset`, если есть, иначе `ptr`; для `Reg` — `ptr` (ширина неизвестна в B1). Для x86 stdcall/fastcall число стековых параметров известно точно: `purge / 4` (+2 регистровых у fastcall) — заполнить до него (`Hypothesis` у непрочитанных).

*Соглашение.* Win64 — `Win64`, `Confirmed`. x86: `purge = frame.purge.unwrap_or(0)`; `fast = entry_used(ecx) || entry_used(edx)`; `purge > 0` → `Fastcall` при `fast`, иначе `Stdcall` — `Confirmed`; `purge == 0 && fast` → `Fastcall`, `Hypothesis`; `purge == 0 && ∃ caller.cleanup > 0` → `Cdecl`, `Confirmed`; иначе `Cdecl`, `Hypothesis`.

*Возврат.* На каждом `Return`: версия `ret_int`, достигающая его (`reaching_versions` на индексе `Return`); `Origin::Entry` — свидетельства нет; иначе `Int` шириной: определяющая операция `IntZExt` с входом 4 → 4; `Piece(hi, x)`/`Piece(x, lo)` → размер узкого операнда (1/2, на x86 — 4 при `Piece(hi, x)` c `x.size == 4`); иначе `ptr`; если на x86 `ret_hi` (edx) тоже не-Entry → 8. `ret_float` (Win64 xmm0) не-Entry → `Float` (8; определена через `Piece` с 4-байтовым куском → 4). Callers: `ret_used == Some(k)` → `k`, `Confirmed`. Иначе: только Int → `Int, Hypothesis`; только Float → `Float, Hypothesis`; оба → `Int, Hypothesis`; ничего → `None`.

*`preserved`.* Для каждого `r ∈ abi.nonvolatile`: на **каждом** `Return` все `reaching_versions(r)` — либо `Entry`, либо выход `Load` с адресом `rel == Known(k)`, где слот `k` — `Saved{reg: r}`. Нет `Return` → пусто.

*`noreturn`.* В SSA нет `Return`, нет `BranchInd` и нет `Branch`/`CBranch` на адрес вне `[entry_addr, end)` (хвостовой вызов — не доказательство), и каждый блок без преемников заканчивается `Call`/`CallInd`/`Intrinsic`; функция из одних циклов (блоков без преемников нет) — `noreturn`. Сигнатуры вызываемых здесь **не** используются: `int3`-набивка после `call die` проваливается в CFG следующей функции (`Flow::Next`), и до тех пор, пока `recover_cfg` не режет CFG на вызове noreturn-цели (список B0, B3), свидетельство от вызываемого ничего не даёт — записать в модульный комментарий и в журнал как рулинг.

*Бюджет.* `spend_ops(1)` на операцию при обходах; исчерпание — `Partial` с `BudgetExhausted` и тем, что есть (`bottom` + собранное).

*`confidence`.* `Unknown`, если `frame.rel.is_empty()` (отказ); иначе `min(convention_confidence, min params.confidence, ret.confidence или Confirmed при None)`.

*Диагностики.* Кадр несбалансирован → все диагностики кадра копируются, `done = false` (стековые параметры ненадёжны).

**`caller_site`**: найти `Call`/`CallInd` с `op.addr == at` (первый); для каждого `int_args[i]`/`fastcall_args[i]`/`float_args[i]`: `reaching_versions` содержит значение с `Origin ∈ {Op, Phi, Call}` → `placed (i, Int|Float)`; `frame.calls` по `at` → `stack_args` как `(index, Int)`, `cleanup`; `ret_used`: `ssa.call_results()[at]` — значение в `ret_int` с `uses_of > 0` → `Int`; `ret_float` с `uses_of > 0` → `Float`; оба → `Int`.

**`reaching_versions`** — как `reaching_roots` в `vect-analysis/src/passes/dce.rs`, но для одного слота и до операции `op_index` (не включая её): объединение `live_out_candidates` предшественников для слота, φ блока перекрывает, записи блока с выходом в `Location::Slot(slot)` перекрывают, `Call` до `op_index` перекрывает своими `Call`-значениями этого слота. Для синтетического входа предшественников нет — `Entry`-значение слота (найти в `values`).

- [ ] **Step 1: Падающие тесты** — `crates/vect-decomp/tests/signature_test.rs` (используя `common::build`, `analyze_frame`, `Abi`):

```rust
/// Win64: `lea eax, [rcx+rdx]; ret` — два подтверждённых int-параметра, возврат int 4.
#[test]
fn win64_two_used_registers_are_two_confirmed_params() {
    let ssa = build(64, |a| { a.lea(eax, dword_ptr(rcx + rdx))?; a.ret() });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Win64);
    assert_eq!(s.count(), 2);
    assert!(s.params.iter().all(|p| p.confidence == Confidence::Confirmed && p.kind == ValueKind::Int));
    assert_eq!(s.params[1].loc, ParamLoc::Reg(RDX));
    assert_eq!(s.ret, Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis }));
    assert!(!s.noreturn);
    assert_eq!(s.purge, 0);
}

/// Win64: используется только r8 — rcx и rdx заполнены гипотезами, count 3, confirmed_count 3.
#[test]
fn a_gap_before_a_used_register_is_filled_with_hypotheses() {
    let ssa = build(64, |a| { a.mov(rax, r8)?; a.ret() });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.count(), 3);
    assert_eq!(s.params[0].confidence, Confidence::Hypothesis);
    assert_eq!(s.params[2].confidence, Confidence::Confirmed);
    assert_eq!(s.confidence, Confidence::Hypothesis);
}

/// Win64: xmm1 используется — параметр 1 вещественный; возврат через xmm0 — Float.
#[test]
fn xmm_registers_are_float_params_and_a_float_return() {
    let ssa = build(64, |a| { a.addsd(xmm1, xmm1)?; a.movaps(xmm0, xmm1)?; a.ret() });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.params[1].kind, ValueKind::Float);
    assert_eq!(s.params[1].loc, ParamLoc::Reg(xmm(1)));
    assert_eq!(s.ret.map(|r| r.kind), Some(ValueKind::Float));
}

/// Win64: `push rbx; mov rbx, rcx; …; pop rbx; ret` — rbx сохранён, не параметр; rcx — параметр.
#[test]
fn a_saved_register_is_preserved_and_not_a_parameter() {
    let ssa = build(64, |a| { a.push(rbx)?; a.mov(rbx, rcx)?; a.lea(eax, dword_ptr(rbx + 1))?; a.pop(rbx)?; a.ret() });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.count(), 1);
    assert!(s.preserved.contains(&RBX), "{:?}", s.preserved);
    assert!(s.preserved.contains(&RSI)); // не тронут — входное значение доходит до ret
}

/// Win64: параметр, переданный насквозь: `call g; ret` где g использует rcx — rcx подтверждён вызываемым.
#[test]
fn a_pass_through_register_is_confirmed_by_the_callee() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?; a.call(g)?; a.add(rsp, 40)?; a.ret()?;
        a.set_label(&mut g)?; a.mov(eax, ecx)?; a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let call_at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    let g_sig = Signature {
        convention: Convention::Win64, convention_confidence: Confidence::Confirmed,
        params: vec![Param { index: 0, loc: ParamLoc::Reg(RCX), kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed }],
        ret: None, purge: 0, preserved: vec![], noreturn: false, confidence: Confidence::Confirmed,
    };
    let s = infer_signature(&ssa, &fr, &abi, &[(call_at, &g_sig)], &[], budget()).value;
    assert_eq!(s.count(), 1);
    assert_eq!(s.params[0].confidence, Confidence::Confirmed);
}

/// x86: `mov eax, [esp+4]; ret 4` → stdcall, 1 параметр Confirmed; `ret 8` c ecx → fastcall 3 параметра.
#[test]
fn x86_conventions_follow_ret_imm_and_ecx() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| { a.mov(eax, dword_ptr(esp + 4))?; a.ret_1(4) });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!((s.convention, s.convention_confidence), (Convention::Stdcall, Confidence::Confirmed));
    assert_eq!(s.count(), 1);
    assert_eq!(s.purge, 4);

    let ssa = build(32, |a| { a.lea(eax, dword_ptr(ecx + edx))?; a.add(eax, dword_ptr(esp + 4))?; a.ret_1(4) });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Fastcall);
    assert_eq!(s.count(), 3);
    assert_eq!(s.params[2].loc, ParamLoc::Stack { offset: 4 });

    let ssa = build(32, |a| { a.mov(eax, dword_ptr(esp + 8))?; a.ret() });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!((s.convention, s.convention_confidence), (Convention::Cdecl, Confidence::Hypothesis));
    assert_eq!(s.count(), 2);
    assert_eq!(s.params[0].confidence, Confidence::Hypothesis);
}

/// Вызывающий: `mov ecx, 1; mov edx, 2; call g; add eax, 1; ret` — placed {0,1}, ret_used Int.
#[test]
fn a_caller_site_reports_what_it_places_and_what_it_reads() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?; a.mov(ecx, 1)?; a.mov(edx, 2)?; a.call(g)?; a.add(eax, 1)?; a.add(rsp, 40)?; a.ret()?;
        a.set_label(&mut g)?; a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    let site = caller_site(&ssa, &fr, &abi, at).unwrap();
    assert_eq!(site.placed, vec![(0, ValueKind::Int), (1, ValueKind::Int)]);
    assert_eq!(site.ret_used, Some(ValueKind::Int));
    assert_eq!(site.cleanup, 0);
    // Гипотезы от вызывающего поднимают count до 2 у функции, которая сама ничего не читает.
    let empty = build(64, |a| a.ret());
    let efr = analyze_frame(&empty, &abi, budget()).value;
    let s = infer_signature(&empty, &efr, &abi, &[], &[site], budget()).value;
    assert_eq!(s.count(), 2);
    assert_eq!(s.confirmed_count(), 0);
    assert_eq!(s.ret, Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed }));
}

/// noreturn: функция из одного бесконечного цикла — без Return; `mov eax, 1; ret` — нет.
#[test]
fn a_function_that_never_returns_is_noreturn() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        a.set_label(&mut l)?;
        a.inc(eax)?;
        a.jmp(l)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert!(s.noreturn);
    assert!(s.ret.is_none());
    let ssa = build(64, |a| { a.mov(eax, 1)?; a.ret() });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    assert!(!infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value.noreturn);
}

#[test]
fn bottom_is_unknown_and_empty() {
    let s = Signature::bottom(&Abi::for_bits(32));
    assert_eq!(s.confidence, Confidence::Unknown);
    assert_eq!(s.convention, Convention::Unknown);
    assert!(s.params.is_empty() && s.ret.is_none() && !s.noreturn);
}
```
Где ассемблерная форма даёт другую (верную) SSA — тест правится с объяснением в отчёте; **ядро под тест не подгоняется**. Если лифтер отказывает на `addsd`/`movaps` (`build` паникует на `is_complete`), взять поддерживаемые SSE-инструкции из `crates/vect-lift/src/x86/sse.rs` (`movsd`, `xorps`, …) — суть теста в чтении `xmm1` и записи `xmm0`.

- [ ] **Step 2: Запустить — не компилируется.** 
- [ ] **Step 3: Реализовать `signature.rs`** по правилам; `lib.rs`: `pub mod signature;`, реэкспорт `pub use signature::{Signature, Param, ParamLoc, Return, ValueKind, Confidence, CallerSite, caller_site, infer_signature}` и `pub use frame::{Frame, Slot, SlotKind, CallSite, StackArg, Rel, analyze_frame, check_frame}`, `pub use abi::{Abi, Convention}`.
- [ ] **Step 4: Тесты зелёные, ворота задачи, журнал `### Задача 4`** (перечень правил, принятые неоднозначности), коммит `feat(decomp): signature — параметры, возврат, соглашение, preserved, noreturn`.

---

### Task 5: `signature` как цикличный запрос

**Files:**
- Modify: `crates/vect-db/src/decomp_query.rs`, `crates/vect-db/src/lib.rs`
- Create/Modify: `crates/vect-db/tests/decomp_query_test.rs`

**Interfaces:**
- Consumes: `infer_signature`, `caller_site`, `frame` (задача 3), `direct_calls`, `call_graph`, `functions`, `vir_ssa`; `Budget::for_profile(Default).iterations` (32).
- Produces:
  ```rust
  #[salsa::tracked(returns(ref), cycle_fn = signature_cycle, cycle_initial = signature_initial)]
  pub fn signature<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Signature>;
  fn signature_initial<'db>(db: &'db dyn Db, _id: salsa::Id, img: ImageInput, _f: Function<'db>) -> Partial<Signature>;  // Partial::complete(Signature::bottom(&abi_of(db, img)))
  fn signature_cycle<'db>(db, cycle: &salsa::Cycle, last: &Partial<Signature>, value: Partial<Signature>, img, f) -> Partial<Signature>;
  ```
  Тело `signature`: SSA `Err`/отказ → `Partial::partial(bottom, Refusal)`; `fr = frame(f)`; `callees`: для каждого `Call` в SSA с константной целью `t`, `t ∈ functions(img)` → `(at, signature(t))` (то есть **прямые вызовы на найденные функции**; цель вне `functions` — пропуск); `callers`: `call_graph(img).callers.get(&entry)` → для каждого `c`: `vir_ssa(c)` `Ok` и `frame(c)` → `caller_site(ssa_c, frame_c, abi, at)` для каждого `Call` с целью `entry` в `ssa_c`; `infer_signature(...)`; диагностики кадра — уже внутри.
  `signature_cycle`: `cap = Budget::for_profile(Profile::Default).iterations`; `if cycle.iteration() < cap { value } else { let mut v = last.clone(); if !v.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted) { v.done = false; v.push(Diagnostic { kind: BudgetExhausted, addr: f.entry(db), message: format!("fixpoint по графу вызовов не сошёлся за {cap} итераций") }); } v }` — идемпотентно: второй вызов возвращает то же значение, и salsa видит сходимость. Сигнатуры функций `cycle_initial`/`cycle_fn` — по `salsa-0.28.2/tests/cycle.rs` (`min_initial`, `cycle_recover`): порядок аргументов `(db, id, inputs…)` и `(db, cycle, last, value, inputs…)`.
  Зависимость `signature(f)` от `signature(c)` вызывающих **не заводится** (рулинг: иначе каждое ребро графа — цикл, и вся компонента связности становится одним fixpoint; сквозная передача параметра покрывается свидетельством от вызываемых).

- [ ] **Step 1: Тесты** — `decomp_query_test.rs` (корпус через `common::corpus`, адреса по имени из PDB):

```rust
/// calls-x64-Od: `two(a, b)` — Win64, 2 подтверждённых параметра; `busy` зовёт `one`/`two`/`four`.
#[test]
fn signatures_of_calls_x64_od_match_the_source() { /* two: count 2, Confirmed; four: count 4; zero: count 0; six: count 6, params[4].loc == Stack{40}, params[5] == Stack{48}; three: ret size 8 (Int) — проверить и записать; five: ret size 1 */ }

/// recursion-x64-Od: рекурсивная функция — цикл сходится, done == true, без BudgetExhausted.
#[test]
fn a_recursive_function_converges_without_exhausting_the_budget() { /* fact/fib из recursion.c: signature(f).done && diagnostics пусты; второй вызов — из кэша (take_executed пуст) */ }

/// Потолок итераций: signature_cycle при iteration ≥ cap возвращает last + BudgetExhausted и идемпотентен.
#[test]
fn the_cycle_cap_returns_the_last_provisional_value_marked_exhausted() { /* сделать signature_cycle доступным тесту через pub(crate)? Нет — тесты интеграционные: вынести логику в `pub fn cap_cycle(last, value, iteration, cap, addr) -> Partial<Signature>` в decomp_query.rs, cycle_fn зовёт её; тест: cap_cycle(&a, b, 32, 32, 0) == cap_cycle(&cap_cycle(&a, b, 32, 32, 0), b, 33, 32, 0) */ }

/// Патч байта против свежей базы: сигнатуры всех функций calls-x64-O2 после патча равны сигнатурам свежей базы.
#[test]
fn signatures_after_a_patch_equal_a_fresh_database() {
    /* open; warm: signature всех functions; plan = oracle::plan_patches(&db, img, 3, 7); for p in plan { patch(&mut db, p.addr, &p.bytes); live = all signatures; fresh = open(patched_file_bytes) + all signatures; assert_eq!(live, fresh) } — байты патченного файла: копия file с заменой по адресу через image.rva/секции: использовать тот же путь, что oracle.rs (посмотреть, как он собирает свежую базу). */
}

/// x86: conv-x86-Od — stdcall/fastcall/cdecl (после задачи 7; здесь — calls-x86-Od: все cdecl, `two` count 2, purge 0).
#[test]
fn x86_cdecl_functions_of_calls_are_cdecl_with_the_right_count() { /* … */ }
```
`three`/`five`: ожидания по ширине возврата проверяются на реальном коде MSVC — если ядро даёт иную ширину, записать в отчёт и утверждать фактическое, **если** оно объяснимо (например, `movsx eax, al` перед `ret` даёт 4); необъяснимое — дефект ядра.

- [ ] **Step 2: Реализовать запрос**, `lib.rs`: `pub use decomp_query::{abi_of, frame, signature}`; доку крейта дополнить абзацем про B1 (первый цикличный запрос, потолок, почему без зависимости от вызывающих).
- [ ] **Step 3: Тесты `cargo test -p vect-db --release --test decomp_query_test`** зелёные; ворота задачи; журнал `### Задача 5` (итерации до сходимости на recursion/lua — `take_executed` подсчёт `signature(` после прогрева: число исполнений / число функций); коммит `feat(db): signature — цикличный запрос с потолком итераций`.

---

### Task 6: Правда о сигнатурах из PDB

**Files:**
- Modify: `crates/vect-symbols/src/lib.rs`, `crates/vect-symbols/tests/pdb_test.rs`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum PdbConvention { NearC, NearFast, NearStd, ThisCall, Other(u8) }   // CV_call_e: 0x00, 0x02, 0x07, 0x0b
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum ArgClass { Int, Float, Struct }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub struct PdbArg { pub class: ArgClass, pub size: u32 }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct PdbSignature {
      pub addr: u64, pub name: String,
      pub convention: PdbConvention,
      pub args: Vec<PdbArg>,
      pub variadic: bool,            // последний аргумент — T_NOTYPE (`...`)
      pub ret: Option<PdbArg>,       // None — void
      pub noreturn: bool,            // ProcedureFlags::never
  }
  /// Процедуры всех модулей и глобального потока, у которых тип — `Procedure` (C); `MemberFunction` — тоже (this — первый аргумент Int ptr).
  pub fn pdb_signatures(pdb_bytes: &[u8], image_base: u64) -> Result<Vec<PdbSignature>, SymbolsError>;
  ```
  Классификация типа аргумента (рекурсивно через `Modifier.underlying_type`): `Primitive` с `indirection.is_some()` → `Int` размера указателя (по `Indirection::Near32` → 4, `Near64` → 8); `Primitive` по `kind`: `Char|UChar|RChar|I8|U8|Bool8|Char8` → Int 1; `WChar|RChar16|Short|UShort|I16|U16|Bool16` → Int 2; `Long|ULong|I32|U32|Bool32|HRESULT|RChar32` → Int 4; `Quad|UQuad|I64|U64|Bool64` → Int 8; `F32` → Float 4; `F64` → Float 8; `F80` → Float 10; `Void` → возврат `None`; иное → `Struct 0`; `Pointer` → Int `attributes.size()` (0 → ptr по `Indirection`/по 8 при неизвестном: **размер указателя брать из `pdb.debug_information()?.machine_type()`**: `Amd64` → 8, иначе 4); `Enumeration` → класс `underlying_type`; `Class`/`Union` → `Struct` c `size` (у forward-reference `properties.forward_reference()` — найти полное определение по имени не нужно: `Struct 0`); `Array` → Int ptr.

- [ ] **Step 1: Тесты** в `pdb_test.rs` (PDB корпуса `calls-x64-Od`, `float-x64-Od`, `calls-x86-Od`):

```rust
#[test]
fn the_signatures_of_calls_carry_counts_classes_and_returns() {
    let sigs = pdb_signatures(&corpus_pdb("calls-x64-Od"), BASE64).unwrap();
    let by = |n: &str| sigs.iter().find(|s| s.name == n).unwrap();
    assert_eq!(by("six").args.len(), 6);
    assert!(by("six").args.iter().all(|a| *a == PdbArg { class: ArgClass::Int, size: 4 }));
    assert_eq!(by("six").ret, Some(PdbArg { class: ArgClass::Int, size: 8 }));
    assert_eq!(by("five").ret, Some(PdbArg { class: ArgClass::Int, size: 1 }));
    assert_eq!(by("zero").args.len(), 0);
    assert_eq!(by("main").args[1], PdbArg { class: ArgClass::Int, size: 8 }); // char**
    assert_eq!(by("six").convention, PdbConvention::NearC);
    assert!(!by("six").variadic && !by("six").noreturn);
}
#[test]
fn double_parameters_are_float_eight() { /* float-x64-Od: функция с double → ArgClass::Float, size 8; возврат double → Float 8 */ }
#[test]
fn x86_pointers_are_four_bytes() { /* calls-x86-Od: main.args[1] == Int 4 */ }
```
Имена функций `float.c` — прочитать из `corpus/src/float.c`.

- [ ] **Step 2: Реализовать** — TPI: `let tpi = pdb.type_information()?; let mut finder = tpi.finder(); let mut iter = tpi.iter(); while let Some(_) = iter.next()? { finder.update(&iter); }` (один проход, потом `finder.find(idx)?.parse()?`) — см. `tpi_and_ipi_iterate_to_the_end` в тестах крейта и `pdb2/examples`. Символы — как `collect_procedures`, плюс `p.type_index`, `p.flags.never`; дедуп по адресу.
- [ ] **Step 3: Тесты зелёные, ворота задачи, коммит** `feat(symbols): pdb_signatures — соглашение, аргументы, возврат, noreturn из TPI`.

---

### Task 7: Программа `conv.c`, ворота «сигнатуры против PDB», тотальность на ловушках

**Files:**
- Create: `corpus/src/conv.c`, `corpus/build/conv-*-*.{exe,pdb}` (6 файлов), `crates/vect-db/tests/signature_gate.rs`
- Modify: `corpus/README.md`, `xtask/src/corpus.rs` (тест `12 * 6` → `13 * 6`), `crates/vect-db/tests/corpus_gate.rs` (тотальность ловушек: + `frame`, `signature`), `crates/vect-db/tests/decomp_query_test.rs` (+ тест на `conv-x86-Od`)

- [ ] **Step 1: `corpus/src/conv.c`** — по образцу `calls.c` (`NOINLINE`, `main` зовёт всё, без CRT-вызовов):

```c
/* conv.c — соглашения x86 (stdcall/fastcall/cdecl), смешанные int/double,
 * неиспользуемые параметры, широкие возвраты, noreturn. На x64 __stdcall и
 * __fastcall игнорируются компилятором — все функции Win64. */
#define NOINLINE __declspec(noinline)

NOINLINE int __stdcall std3(int a, int b, int c) { return a * b - c; }
NOINLINE int __stdcall std1(int a) { return a + 11; }
NOINLINE int __fastcall fast1(int a) { return a * 5; }
NOINLINE int __fastcall fast3(int a, int b, int c) { return a + b * 3 + c * 7; }
NOINLINE int __cdecl cdecl4(int a, int b, int c, int d) { return a - b + c - d; }
NOINLINE double mixed(int a, double b, int c, double d) { return a * b + c * d; }
NOINLINE int unused_second(int a, int b) { (void)b; return a + 1; }
NOINLINE int unused_first(int a, int b) { (void)a; return b + 2; }
NOINLINE long long wide(int a) { return (long long)a << 33; }
NOINLINE short narrow(int a) { return (short)(a * 3); }
NOINLINE char *ptr(char *p, int i) { return p + i; }
NOINLINE void nothing(int *out, int v) { *out = v; }
NOINLINE int seven(int a, int b, int c, int d, int e, int f, int g) { return a + b + c + d + e + f - g; }
NOINLINE float single(float a, float b) { return a * b + 1.0f; }
__declspec(noreturn) NOINLINE void die(int code) { volatile int *p = 0; *p = code; for (;;) { } }

int main(int argc, char **argv) {
    int n = argc, r = 0;
    char buf[8] = "abcdefg";
    (void)argv;
    r += std3(n, n + 1, n + 2);
    r += std1(n);
    r += fast1(n);
    r += fast3(n, n + 1, n + 2);
    r += cdecl4(n, n + 1, n + 2, n + 3);
    r += (int)mixed(n, 1.5, n + 1, 2.5);
    r += unused_second(n, n + 1) + unused_first(n, n + 1);
    r += (int)(wide(n) >> 33);
    r += narrow(n);
    r += (int)(ptr(buf, n & 3) - buf);
    nothing(&r, r + 1);
    r += seven(n, n + 1, n + 2, n + 3, n + 4, n + 5, n + 6);
    r += (int)single((float)n, 2.0f);
    if (n > 1000) die(n);
    return r;
}
```

- [ ] **Step 2: Собрать** — `cargo xtask corpus --only conv` (без `--rebuild`; остальные бинари не трогаются — проверить `git status`: ровно 6 новых файлов в `corpus/build`). Обновить `corpus/README.md` (тринадцать программ, `conv` в перечне, 82 бинаря, матрица) и тест в `xtask/src/corpus.rs` (`13 * 6`). Прогнать `cargo test -p vect-db --release --test corpus_gate` — recall/precision на `conv-*` в норме (если нет — в отчёт, это находка B0-ворот, чинить не здесь, кроме тривиального).

- [ ] **Step 3: Ворота сигнатур** — `crates/vect-db/tests/signature_gate.rs`:

```rust
//! Сигнатуры против PDB корпуса. Правда — типы процедур модулей корпуса
//! (`pdb_signatures`, фильтр по `corpus_objects`). Четыре доли на бинарь и
//! нижние границы после первого замера; регресс — красный.

mod common;
use common::corpus::*;

/// (бинарь, порог strict, порог conv) — заполняется первым замером: strict = измеренное − 0.01 (округлить вниз до сотых), conv = измеренное.
const FLOORS: &[(&str, f64, f64)] = &[];

struct Tally { total: usize, conv: usize, count_confirmed: usize, count_bracket: usize, ret: usize, strict: usize, noreturn_ok: usize }

fn our_convention(c: Convention) -> Option<PdbConvention> { /* Win64|Cdecl → NearC; Stdcall → NearStd; Fastcall → NearFast; Unknown → None */ }
fn class_of(k: ValueKind) -> ArgClass { … }

/// Число параметров PDB в «наших» позициях: на x86 Struct размера s занимает ceil(s/4) слотов; Float 8 на x86 — 2 слота (стек), на Win64 — 1; вариадик — только фиксированная часть.
fn pdb_positions(sig: &PdbSignature, bits: u32) -> usize { … }

#[test]
fn signatures_match_the_pdb_on_every_corpus_binary() {
    for (exe, pdb) in corpus_pairs() {
        if stem.starts_with("traps-") { continue; }
        // truth = pdb_signatures, фильтр по модулям корпуса (по адресу ∈ pdb_modules(...).functions модулей корпуса)
        // for each: s = signature(&db, img, Function::new(&db, addr));
        //   conv: our_convention(s.convention) == Some(t.convention)
        //   count_confirmed: s.confirmed_count() == positions; count_bracket: confirmed_count ≤ positions ≤ s.count()
        //   ret: (s.ret.map(class_of), t.ret.map(|r| r.class)) равны (None == None);
        //   strict: conv && s.count() == positions && все params[i].kind == class аргумента i (Struct → Int) && ret;
        //   noreturn_ok: s.noreturn == t.noreturn
        // eprintln! долей; собрать промахи strict первыми 10 строками "name: ours <печать> vs pdb <печать>"
        // проверить FLOORS (запись отсутствует → без порога, только печать)
    }
}
```
Печать «ours» — `vect_print::signature` появится в задаче 8; здесь — `format!("{s:?}")` компактно (соглашение, count/confirmed, ret).

- [ ] **Step 4: Первый замер** — `cargo test -p vect-db --release --test signature_gate -- --nocapture`. Разобрать промахи по категориям (в отчёт и журнал): (а) неиспользуемые параметры без вызывающих; (б) `main`/CRT-вызовы с лишними `placed`; (в) ширина возврата; (г) x86 double на стеке; (д) дефекты ядра — **чинить в `signature.rs`/`frame.rs`** (с тестом на ассемблере в `signature_test.rs`, воспроизводящим случай), пока промахи не сведутся к (а)–(г). Затем заполнить `FLOORS` для всех не-traps бинарей.

- [ ] **Step 5: Тотальность на ловушках** — в `corpus_gate.rs::every_trap_function_yields_cfg_low_and_ssa_without_panicking_inside_budget` добавить `frame` и `signature` каждой функции (печать `done`/диагностик); в `decomp_query_test.rs` — тест на `conv-x86-Od`: `std3` → `Stdcall`/purge 12/count 3; `fast3` → `Fastcall`/count 3/`params[2].loc == Stack{4}`; `cdecl4` → `Cdecl`; `mixed` на x64 → `params[1].kind == Float`, `params[3].kind == Float`, `ret Float`; `die` → `noreturn` (если MSVC оставил `Return` — записать факт, утверждать фактическое с объяснением).

- [ ] **Step 6: Время** — `#[test] #[ignore] fn time_signatures_of_lua_x64_o2()`: прогрев `signature` всех функций, печать `elapsed` и `executed("signature(")/functions`; запустить `cargo test -p vect-db --release --test signature_gate -- --ignored --nocapture` один раз, числа — в журнал `### Задача 7` (и для `C:\Windows\System32\kernel32.dll`, если есть на хосте, — отдельным `#[ignore]`-тестом, без падения при отсутствии файла).

- [ ] **Step 7: Ворота задачи, коммит** `feat(corpus): conv.c и ворота сигнатур против PDB` (бинари и PDB — в том же коммите).

---

### Task 8: Печать, CLI и MCP: `signature`, `frame`

**Files:**
- Modify: `crates/vect-print/src/lib.rs`, `crates/vect-print/Cargo.toml` (+ `vect-decomp`), `crates/vect-cli/src/main.rs`, `crates/vect-mcp/src/tools/{mod.rs,args.rs}`, `docs/mcp.md`, `crates/vect-mcp/tests/{mirror_test.rs,docs_test.rs,tools_test.rs}`, `README.md`/`docs/` — там, где перечислены подкоманды `vectre` (найти `grep -rn "ssa-census" docs README.md`).

**Interfaces:**
- Produces:
  ```rust
  // vect-print
  pub fn signature(path: &str, bits: u32, addr: u64, s: &Partial<Signature>, abi: &Abi) -> String;
  pub fn frame(path: &str, bits: u32, addr: u64, f: &Partial<Frame>, abi: &Abi) -> String;
  ```
  Формат `signature` (одна строка на поле; `?` — гипотеза, `!` — неизвестно):
  ```
  <path>: <bits>-bit, signature of 0x140001000 (confirmed|hypothesis|unknown)
    convention: win64
    params: 3 (confirmed 3)
      0: rcx int:8
      1: rdx int:8 ?
      2: xmm2 float:8
      3: [rsp+40] int:4 ?
    returns: int:4 ?            | returns: void ?       | returns: float:8
    purge: 0
    preserved: rbx rbp rsi rdi r12 r13 r14 r15 xmm6 … xmm15
    noreturn: no
    diagnostics: none           | по строке: `<kind> @0x…: <message>`
  ```
  Формат `frame`:
  ```
  <path>: <bits>-bit, frame of 0x140001000 (balanced|unbalanced), purge 0
    slots: 5
      [-40,-36) local            r1 w1
      [-8,0)    saved rbx        r1 w1
      [0,8)     return address
      [8,16)    home 0           r1 w1
      [16,24)   home 1           r0 w1
    calls: 1
      0x140001020 sp -40 -> 0x140001100 stack args [4:4] cleanup 0
    returns: 0x140001031 sp +8
    diagnostics: none
  ```
  CLI: `vectre signature <path> <addr>`, `vectre frame <path> <addr>` — `open`, `cfg_of` пуст → `bail!` как у `ssa`; печать через `vect_print`; отказ (`Refusal` в диагностиках) печатается как есть, код выхода 0 (ответ есть — таково правило тотальности; в отчёт).
  MCP: инструменты `signature` и `frame` (аргументы `AddrArgs`: `image`, `addr`), `SignatureOut { addr, convention: String, confidence: String, params: Vec<ParamOut{index, loc: String, kind: String, size: u16, confidence: String}>, ret: Option<RetOut>, purge: u32, preserved: Vec<String>, noreturn: bool, done: bool, diagnostics: Vec<DiagnosticOut{kind: String, addr: u64, message: String}> }`, `FrameOut { addr, balanced, purge: Option<u32>, slots: Vec<SlotOut{offset: i64, size: u32, kind: String, reads, writes}>, calls: Vec<CallOut{at, sp: Option<i64>, target: Option<u64>, stack_args: Vec<(usize,u16)>, cleanup}>, returns: Vec<(u64, Option<i64>)>, done, diagnostics }` — `both(text, &out)`; текст — та же `vect_print`-функция, что в CLI. Ресурсы `vectre://{image}/signature/{addr}` — **не добавлять** (правило F: ресурсы — только для листингов; в отчёт).

- [ ] **Step 1: `vect-print`** — две функции + юнит-тест на формат по построенной вручную `Signature`/`Frame` (точные строки выше).
- [ ] **Step 2: CLI** — две подкоманды; smoke-тест в `crates/vect-cli/tests/` по образцу существующих (найти, как тестируются `ssa`/`cfg`: если через `assert_cmd`/`std::process::Command` — так же) на `corpus/build/calls-x64-Od.exe` и адресе `two` (адрес — из PDB через `vect-symbols`, dev-зависимость, либо взять из `vectre functions` — как удобнее, но без магических констант в тесте).
- [ ] **Step 3: MCP** — регистрация двух инструментов; `docs/mcp.md`: две строки таблицы (первая строка описания слово в слово), абзац в «как работать» («`signature` перед `ssa`: сколько аргументов, что возвращает»); `docs_test`: `assert_eq!(expected.len(), 24)`; `mirror_test`: `signature`/`frame` точки входа notepad зеркалят CLI побайтно; `tools_test`: адрес не-код → `is_error` с текстом как у CLI; функция с отказом лифтера → **не** `is_error`, `done == false`, `diagnostics[0].kind == "Refusal"`.
- [ ] **Step 4: Ворота задачи** (`cargo test -p vect-mcp` в debug — сборка debug не мешает работающему release-серверу), журнал `### Задача 8`, коммит `feat(cli,mcp): signature и frame — печать, подкоманды, инструменты`.

---

## Самопроверка плана

**Покрытие спека.** §3.1: источники (PDB — только как правда в воротах, рулинг «Чего нет»; использование на входе/выходе — задача 4; согласование с вызывающими и вызываемыми — задачи 4–5; `cycle_fn`/`cycle_initial`, решётка конечной высоты, потолок → дно-не-паника — задача 5; соглашения Win64 и x86 по `ret imm`/`ecx` — задача 4; `thiscall` — сознательно нет). §3.2: SP как символьное смещение, `push/pop/sub/enter/leave/alloca` — задача 2 (все они — `IntAdd/IntSub/Copy` над SP в Low; `alloca` → `Top` → диагностика); слоты с интервалами и классификация (аргумент, сохранённый, локальная, канарейка; spill — объединён с локальной, рулинг) — задача 2; `Frame::Unbalanced`/`__unknown_sp` — `FrameUnbalanced` с сообщением, слот не заводится — задача 2. §4: единица — функция, `Budget` — единственные лимиты — все задачи. §5.1: тотальность — ворота задач 3, 7. §9 B1: ворота «сигнатуры vs PDB — число и порог» — задача 7; «`FrameUnbalanced` только на ловушках» — задача 3 (потолок по бинарям, ловушки — печать). §3.6: `vect-decomp` ядра, `vect-db` запросы, `vect-print`, CLI/MCP — задача 8.

**Типы между задачами.** `Abi::{for_bits, name, is_nonvolatile, stack_arg_offset, stack_arg_index}`, константы `RAX…R15`, `xmm(n)` — задачи 1→2,4,8. `Frame{rel, slots, calls, returns, purge, balanced}`, `Slot{offset,size,kind,reads,writes}`, `SlotKind::{ReturnAddress, Arg{index}, Home{index}, Saved{reg}, Cookie, Outgoing, Local}`, `CallSite{at, sp, target, stack_args, cleanup}`, `StackArg{index,size}`, `Rel::{Bottom,Known,Top}`, `analyze_frame`, `check_frame`, `FrameMismatch` — задачи 2→3,4,8. `run_ssa_values` — 3. `Signature{convention, convention_confidence, params, ret, purge, preserved, noreturn, confidence}`, `Param{index, loc, kind, size, confidence}`, `ParamLoc::{Reg, Stack{offset}}`, `Return{kind,size,confidence}`, `Confidence`, `ValueKind`, `CallerSite{caller, at, placed, cleanup, ret_used}`, `caller_site`, `infer_signature`, `reaching_versions`, `Signature::{bottom, count, confirmed_count}` — 4→5,7,8. `frame`, `signature`, `abi_of`, `cap_cycle` — 5→7,8. `PdbSignature{addr,name,convention,args,variadic,ret,noreturn}`, `PdbArg{class,size}`, `ArgClass`, `PdbConvention`, `pdb_signatures` — 6→7.

**Заглушек нет**: каждая задача содержит тесты с утверждениями и правила реализации; там, где ожидание зависит от реального кода MSVC/лифтера, сказано, что правится и как это обосновывается в отчёте.

## Что после B1 (не в этой стадии)

- **Оракул 1 × remu64: прицельные случаи 32-битного управляющего потока.** Мутационный свип remu64 (сессия r-emu, 2026-09-13) оставил восемь выживших мутантов в `control_flow.rs`, пять из них — выбор ширины: `near_call_ret_width`, `enter_leave_width`, `loop_counter_width` (`ecx` vs `cx` под 67h), `write_frame_reg` для `(RSP,2)` и `(RSP,4)`. Это ровно те формы, на которые опирается восстановление CFG в 32-битном режиме. Первый пункт после слияния B1: в `crates/vect-lift/tests/oracle_mode32.rs` — по тесту на каждую пару «инструкция × ширина операнда» (`call`/`ret` near с 66h и без, `enter`/`leave` в 16/32, `loop`/`loope`/`loopne` с 67h и без, `push`/`pop`/`mov` в `sp`/`esp` как регистр кадра). Сходятся — мутанты remu64 закрыты внешним свидетелем; расходятся — судья мануал Intel, исправление идёт в `../remu64` (`r-emu`, ветка `main`, как `ae06a7e`/`b26880b`), запись — в журнал стадии. remu64 остаётся path-зависимостью на живой `main`, без пина; перед оракульными воротами — `git -C ../remu64 pull --ff-only`.
