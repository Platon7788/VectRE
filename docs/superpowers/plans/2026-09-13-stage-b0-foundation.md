# Стадия B0 — фундамент декомпилятора — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Снять три долга, на которых стоит декомпилятор (оракул 2 обрывался на первом глобале и на первом вызове; функции с ребром на вход отказывались), и построить корпус с ground truth (исходники × MSVC × PDB, корпус ловушек, опциональная сверка с Ghidra) плюс типы устойчивости (`Budget`, `Diagnostic`, `Partial`), чтобы B1–B4 измерялись с первого дня.

**Architecture:** `Machine` получает сегментную память (образ read-only под `Arc`, записи — в оверлей), оба исполнителя проходят вызовы синтетическим возвратом с детерминированным заклинанием volatile-регистров, а `build_ssa` заводит для них свежие версии (`Origin::Call`); синтетический входной блок снимает `EntryHasPredecessors`. Новый крейт `vect-decomp` (пока — типы устойчивости), новый крейт `vect-symbols` (`pdb2`), `xtask corpus`/`traps`/`compare-ghidra`, каталог `corpus/` с закоммиченными бинарями и PDB.

**Tech Stack:** Rust stable 1.98, edition 2024; `pdb2 = "0.10.2"`; MSVC из VS 18 (`cl.exe`, `ml64.exe`, `ml.exe`, `link.exe` в `C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Tools\MSVC\14.51.36231\bin\Hostx64\{x64,x86}`); lua 5.4.7 (MIT); salsa только в `vect-db`.

**Spec:** `docs/superpowers/specs/2026-09-13-stage-b-decompiler-design.md` (§5, §6, §7, §9 — строка B0)

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`; воркспейсные `.workspace = true` во всех новых крейтах.
- **salsa виден только в `vect-db`**; ядра базу не видят; новые запросы — по строчке в `vect-db`.
- **Оракулы — ворота, не отчёты.** Оракул 1 (`vect-lift` tests) и ворота A2b/A3/A4/F остаются зелёными: `cargo test --workspace` без правок ожиданий, **кроме** случаев, названных в задачах 2–4 (SSA с вызовами и синтетический вход печатаются иначе — только для функций, которых это касается; правки ожиданий перечислены в отчёте задачи с причиной).
- **Побайтовое зеркало F** держится: CLI и MCP печатают одной функцией `vect-print`; тест `mirror_test` зелёный.
- **Детерминизм.** Синтетические значения после вызова — чистая функция от (адрес вызова, слот); один и тот же результат в `run` и `run_ssa`.
- **Корпус коммитится собранным** (архитектурный §12); `xtask corpus` без `cl.exe` — пропуск с пометкой, ворота идут по закоммиченным файлам. Размер `corpus/` в репозитории — ≤ 60 МБ (число — в журнал).
- **Ни одной паники** на корпусе ловушек: ворота не ловят паник (`catch_unwind` запрещён) — паника ядра на любой функции корпуса = красный тест.
- **Каждая задача заканчивается зелёными** `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --exclude vect-db` (debug) и `cargo test -p vect-db --release` (политика F); полный debug-прогон — контролёр перед слиянием.
- **Ветка `stage-b` в основном чекауте**; коммиты по задаче.
- **Код в плане — справочный.** Судья — тесты и оракулы; API `pdb2` — по исходникам крейта (`~/.cargo/registry/src/*/pdb2-0.10.2/`, `examples/`), не по памяти.

## Порядок и измерение

Метрика B0 — три числа в журнал `docs/superpowers/journals/2026-09-13-stage-b0-journal.md` (создаётся в задаче 1): (1) доля функций `Same` в `ssa_census` notepad64/kernel32 до и после задач 2–3 (было: notepad64 `same_error` 370 из 451 — «первый неотображённый глобал»); (2) совпадение `functions` с PDB на корпусе (ворота ≥ 99 %); (3) корпус ловушек — 100 % функций дают CFG/Low/SSA без паник в бюджет. Каждая задача дописывает `### Задача N`.

## Структура файлов

```
crates/vect-vir-interp/src/lib.rs        # Machine: сегменты образа (Arc<[u8]>) + оверлей; вызовы — синтетический возврат
crates/vect-vir-interp/src/ssa_run.rs    # то же для run_ssa; синтетический входной блок
crates/vect-vir-interp/src/clobber.rs    # НОВЫЙ: волатильные слоты по соглашению, synthetic(value_of(call_addr, slot))
crates/vect-ir/src/ssa.rs                # Origin::Call, SsaBlock synthetic entry (флаг)
crates/vect-analysis/src/ssa_build.rs    # Call → свежие версии волатильных; синтетический вход вместо EntryHasPredecessors
crates/vect-analysis/src/oracle2.rs      # seed_machine(st, image: Option<&ImageMap>), compare_one(…, image)
crates/vect-db/src/ssa_census_query.rs   # ssa_verdict передаёт секции образа
crates/vect-decomp/                      # НОВЫЙ: Budget, Profile, Diagnostic{kind, addr, message}, Partial<T>
crates/vect-symbols/                     # НОВЫЙ: pdb2 → PdbFunction{addr, len, name}, PdbImage
xtask/src/{main.rs, corpus.rs, traps.rs, ghidra.rs, msvc.rs}
corpus/README.md                         # состав, лицензии, как пересобрать
corpus/src/{cond.c, loops.c, switch.c, calls.c, recursion.c, structs.c, arrays.c, strings.c, fptr.c, goto.c, float.c, bits.c}
corpus/src/lua-5.4.7/                    # исходники lua (MIT), как есть
corpus/traps/{flatten.c, opaque.c, junk.asm, overlap.asm, pushret.asm, callpop.asm, seh.c, indirect.c, vm.c}
corpus/build/<name>-<arch>-<opt>.{exe,pdb}   # результат xtask corpus / traps, закоммичен
crates/vect-db/tests/corpus_gate.rs      # functions vs PDB ≥ 99 %; ловушки без паник
docs/superpowers/journals/2026-09-13-stage-b0-journal.md
```

---

## Task 1: `vect-decomp` — типы устойчивости, и журнал

**Files:**
- Create: `crates/vect-decomp/Cargo.toml`, `crates/vect-decomp/src/lib.rs`, `crates/vect-decomp/src/budget.rs`, `crates/vect-decomp/src/diagnostic.rs`
- Modify: `Cargo.toml` (`vect-decomp` в `[workspace.dependencies]`; `members` — glob `crates/*` уже ловит)
- Test: `crates/vect-decomp/tests/budget_test.rs`
- Create: `docs/superpowers/journals/2026-09-13-stage-b0-journal.md`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Profile { Fast, Default, Thorough }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub struct Budget { pub ops: u64, pub iterations: u32, pub egraph_nodes: u32, pub wall: Duration }
  impl Budget { pub fn for_profile(p: Profile) -> Self; }   // Fast: 200k/8/2k/200ms; Default: 2M/32/20k/2s; Thorough: 20M/128/200k/20s
  pub struct Meter { … }                     // счётчик расхода: ops/iterations; wall — от Instant::now()
  impl Meter { pub fn new(b: Budget) -> Self; pub fn spend_ops(&mut self, n: u64) -> Result<(), Exhausted>; pub fn tick(&mut self) -> Result<(), Exhausted>; pub fn exhausted(&self) -> Option<Exhausted>; }
  #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)] pub enum Exhausted { #[error("бюджет операций {0} исчерпан")] Ops(u64), #[error("бюджет итераций {0} исчерпан")] Iterations(u32), #[error("бюджет времени {0:?} исчерпан")] Wall(Duration) }
  #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
  pub enum DiagnosticKind { Flattening, OpaquePredicate, JunkPadding, OverlappingInstructions, ExceptionFlow, IndirectUnresolved, VmDispatcher, SelfModifying, FrameUnbalanced, BudgetExhausted, EntryHasPredecessors, Refusal }
  #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
  pub struct Diagnostic { pub kind: DiagnosticKind, pub addr: u64, pub message: String }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Partial<T> { pub value: T, pub done: bool, pub diagnostics: Vec<Diagnostic> }
  impl<T> Partial<T> { pub fn complete(value: T) -> Self; pub fn partial(value: T, why: Diagnostic) -> Self; pub fn push(&mut self, d: Diagnostic); }
  ```
  `serde`/`schemars` — потому что MCP (F) отдаст диагностику как JSON; версии из `[workspace.dependencies]` (`serde`, `schemars` уже там с F).

- [ ] **Step 1: Тест первым** — `crates/vect-decomp/tests/budget_test.rs`:
```rust
use std::time::Duration;
use vect_decomp::{Budget, Exhausted, Meter, Partial, Profile, Diagnostic, DiagnosticKind};

#[test]
fn ops_budget_runs_out_exactly_at_the_limit() {
    let mut m = Meter::new(Budget { ops: 10, iterations: 1, egraph_nodes: 1, wall: Duration::from_secs(60) });
    assert!(m.spend_ops(10).is_ok());
    assert_eq!(m.spend_ops(1), Err(Exhausted::Ops(10)));
    assert_eq!(m.exhausted(), Some(Exhausted::Ops(10)));
}

#[test]
fn iteration_budget_counts_ticks() {
    let mut m = Meter::new(Budget { ops: 1, iterations: 2, egraph_nodes: 1, wall: Duration::from_secs(60) });
    assert!(m.tick().is_ok());
    assert!(m.tick().is_ok());
    assert_eq!(m.tick(), Err(Exhausted::Iterations(2)));
}

#[test]
fn profiles_are_ordered() {
    let f = Budget::for_profile(Profile::Fast);
    let d = Budget::for_profile(Profile::Default);
    let t = Budget::for_profile(Profile::Thorough);
    assert!(f.ops < d.ops && d.ops < t.ops);
    assert!(f.wall < d.wall && d.wall < t.wall);
}

#[test]
fn a_partial_result_carries_its_reason() {
    let p = Partial::partial(42u32, Diagnostic { kind: DiagnosticKind::BudgetExhausted, addr: 0x1000, message: "ops".into() });
    assert!(!p.done);
    assert_eq!(p.diagnostics.len(), 1);
    assert!(Partial::complete(1u8).done);
}
```

- [ ] **Step 2: Запустить** — `cargo test -p vect-decomp` — FAIL (крейта нет).

- [ ] **Step 3: Крейт** — `crates/vect-decomp/Cargo.toml` (`name = "vect-decomp"`, всё `.workspace = true`; deps: `thiserror`, `serde`, `schemars` — workspace); `src/lib.rs` с доккомментарием крейта: что это ядро декомпилятора (B1–B4 добавят `signature`/`frame`/`high`/`structure`), базу не видит, `Budget` — единственное место с лимитами, `Partial` — форма ответа каждой стадии (спек §5.1). `budget.rs`, `diagnostic.rs` по интерфейсу.

- [ ] **Step 4: Ворота** — `cargo test -p vect-decomp`; `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`.

- [ ] **Step 5: Журнал** — создать `docs/superpowers/journals/2026-09-13-stage-b0-journal.md` (шапка: спек, план, ветка `stage-b`, база — хеш коммита плана) и `### Задача 1`.

- [ ] **Step 6: Commit** — `git commit -m "Give the decompiler a budget and a way to say what it could not do"`.

---

## Task 2: Память образа в `Machine`, и оракул 2 за первым глобалом

**Files:**
- Modify: `crates/vect-vir-interp/src/lib.rs` (`Machine`: сегменты), `crates/vect-analysis/src/oracle2.rs` (`seed_machine`, `compare_one` с образом), `crates/vect-db/src/ssa_census_query.rs` (`ssa_verdict` передаёт секции), `crates/vect-analysis/tests/oracle2_test.rs`, `crates/vect-cli/tests/ssa_census_test.rs` (ожидания чисел — см. Step 6)
- Test: `crates/vect-vir-interp/tests/segments_test.rs`

**Interfaces:**
- Produces:
  ```rust
  // vect-vir-interp
  pub struct Segment { pub base: u64, pub bytes: Arc<[u8]>, pub writable: bool }
  impl Machine {
      pub fn map_segment(&mut self, seg: Segment);            // чтение — из bytes, запись — в оверлей (если writable), иначе InterpError::ReadOnly{addr}
      pub fn overlay(&self) -> &FxHashMap<u64, u8>;             // записанные байты (для сравнения машин)
  }
  // InterpError += ReadOnly { addr: u64 }
  // vect-analysis::oracle2
  #[derive(Clone)] pub struct ImageMap { pub segments: Vec<Segment> }   // все секции образа: исполняемые и .rdata — read-only, .data/.bss — writable
  impl ImageMap { pub fn of(image: &vect_image::Image) -> Self; }
  pub fn seed_machine(st: &State, image: Option<&ImageMap>) -> Machine;
  pub fn compare_one(lifted: &LiftedFunc, ssa: &SsaFunc, bits: u32, st: &State, image: Option<&ImageMap>) -> Outcome;
  ```
  Сравнение машин после прогона: регистры (как сейчас), страница `DATA` (как сейчас) **и** `overlay()` обеих машин (равенство карт).

- [ ] **Step 1: Тесты первыми** — `segments_test.rs`:
```rust
use std::sync::Arc;
use vect_ir::Varnode;
use vect_vir_interp::{InterpError, Machine, Segment};

#[test]
fn a_mapped_segment_reads_the_image_bytes_and_writes_go_to_the_overlay() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x1000, bytes: Arc::from(&[1u8, 2, 3, 4][..]), writable: true });
    assert_eq!(m.read(&Varnode::ram(0x1002, 1)).unwrap(), 3);
    m.write(&Varnode::ram(0x1002, 1), 9).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x1002, 1)).unwrap(), 9);
    assert_eq!(m.overlay().get(&0x1002), Some(&9));
    assert_eq!(m.read(&Varnode::ram(0x1003, 1)).unwrap(), 4, "untouched byte still comes from the image");
}

#[test]
fn a_read_only_segment_refuses_writes_and_the_page_map_still_works() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x2000, bytes: Arc::from(&[0xAAu8; 16][..]), writable: false });
    assert_eq!(m.write(&Varnode::ram(0x2000, 1), 1), Err(InterpError::ReadOnly { addr: 0x2000 }));
    m.map(0x3000, 4);
    m.write(&Varnode::ram(0x3001, 1), 7).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x3001, 1)).unwrap(), 7);
    assert!(matches!(m.read(&Varnode::ram(0x4000, 1)), Err(InterpError::Unmapped { addr: 0x4000 })));
}

#[test]
fn a_multibyte_read_may_straddle_overlay_and_image() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x1000, bytes: Arc::from(&[0x11u8, 0x22, 0x33, 0x44][..]), writable: true });
    m.write(&Varnode::ram(0x1001, 1), 0xEE).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x1000, 4)).unwrap(), 0x4433EE11);
}
```
`oracle2_test.rs` — добавить: функция notepad64, которая раньше давала `SameError("unmapped memory at …")`, с `Some(&ImageMap::of(&image))` даёт `Same`; и мутационный тест: `compare_one` с образом, где SSA-сторона подменена (уже есть образец в этом файле — расширить: расхождение в записи в `.data` ловится через `overlay`).

- [ ] **Step 2: Запустить** — `cargo test -p vect-vir-interp --test segments_test` — FAIL.

- [ ] **Step 3: `Machine` с сегментами** — `ram: FxHashMap<u64,u8>` остаётся оверлеем и «страницами `map`»; добавить `segments: Vec<Segment>`; чтение байта: оверлей → сегмент (бинарный поиск по `base`, сегменты не пересекаются — `map_segment` это проверяет `debug_assert`) → `Unmapped`; запись: если адрес в read-only сегменте и не в `map`-страницах — `ReadOnly`; иначе в оверлей. `map(addr, len)` как раньше (пишет нули в оверлей — это и есть «страница»). `overlay()` возвращает `&ram`. Производительность: чтение 8 байт — 8 обращений; допустимо (оракул и так побайтовый).

- [ ] **Step 4: `ImageMap`, `seed_machine`, `compare_one`** — `ImageMap::of`: для каждой секции `Image::sections()` — байты `image.bytes_at(start, end-start)` в `Arc<[u8]>`, `writable = !executable && имя не `.rdata`` (грубо, но честно: `.rdata` read-only, `.data`/`.bss`/`.idata` писать можно; MSVC кладёт константы в `.rdata`). `seed_machine(st, image)`: как раньше, затем `map_segment` для каждого. `compare_one(…, image)`: обе машины с одним образом; после прогона дополнительно `assert overlay equal` — расхождение `память [addr]`. Все существующие вызовы `compare_one(…)`/`seed_machine` получают `None`, кроме `ssa_verdict` в `vect-db`, который передаёт `Some(&ImageMap::of(img.parsed(db)))` — построить один раз на образ: `ImageMap` — результат запроса `image_map(db, img) -> ImageMap` (`returns(ref)`, `HIGH`, `PartialEq` по `Arc::ptr_eq`+длине — или `Clone` + `PartialEq` побайтово; выбрать `PartialEq` побайтово, это один раз на образ).

- [ ] **Step 5: Ворота** — `cargo test -p vect-vir-interp -p vect-analysis`; `cargo test -p vect-db --release --test snapshot_test --test queries_test`; `cargo test -p vect-cli --test ssa_census_test` — **ожидания чисел `same`/`same_error` изменятся** (функции перестанут отваливаться на первом глобале): обновить ожидания в `ssa_census_test.rs` и `ssa_real_image_test.rs`, записать старые и новые числа в журнал (это и есть метрика 1 этой стадии). `diverged` обязан остаться 0 — если нет, это находка (лифтер или SSA лгали за первым глобалом), и она чинится, а не прячется: расследовать по `Diverged { what, low, ssa }`, зафиксировать в журнале.

- [ ] **Step 6: Журнал** — `### Задача 2`: числа до/после по пяти образам (`vectre ssa-census <path> --states 4`), любые найденные расхождения.

- [ ] **Step 7: Commit** — `git commit -m "The oracle can read the image now, so a function no longer stops at its first global"`.

---

## Task 3: Вызовы: синтетический возврат в исполнителях, свежие версии в SSA

**Files:**
- Create: `crates/vect-vir-interp/src/clobber.rs`
- Modify: `crates/vect-vir-interp/src/lib.rs` (`run`: `Call`/`CallInd` → синтетический возврат), `crates/vect-vir-interp/src/ssa_run.rs` (то же), `crates/vect-ir/src/ssa.rs` (`Origin::Call`), `crates/vect-analysis/src/ssa_build.rs` (Call определяет волатильные), `crates/vect-analysis/src/passes/dce.rs` (Call — побочный эффект, не удаляется; его определения удаляются как обычные мёртвые), `crates/vect-db/src/ssa_census_query.rs` (`call_merge_liveness_holds` — R11 пересмотреть: вызов теперь **сам** определяет волатильные, поэтому предшествующие версии волатильных слотов у вызова мертвы по праву — правило R11 сужается до **не-волатильных** слотов; записать как рулинг B0-R1 в журнале)
- Test: `crates/vect-vir-interp/tests/call_test.rs`, `crates/vect-analysis/tests/ssa_call_test.rs`, правки ожиданий `ssa_real_image_test.rs` (печать SSA функций с вызовами меняется: появляются определения после `CALL`)

**Interfaces:**
- Produces:
  ```rust
  // vect-vir-interp::clobber
  pub const WIN64_VOLATILE_GP: [u64; 7] = [0, 1, 2, 8, 9, 10, 11];      // rax rcx rdx r8 r9 r10 r11 — индексы регистрового файла (n*8)
  pub const WIN64_VOLATILE_XMM: std::ops::Range<u8> = 0..6;               // xmm0–xmm5
  pub const X86_VOLATILE_GP: [u64; 3] = [0, 1, 2];                       // eax ecx edx
  pub fn volatile_slots(bits: u32) -> Vec<Varnode>;                       // GP (8 байт), xmm (16), флаги CF PF AF ZF SF OF
  pub fn synthetic(call_addr: u64, slot: &Varnode) -> u128;               // splitmix64(call_addr ^ slot.offset.rotate_left(17)) — детерминированно; флаги — младший бит
  ```
  Семантика вызова в обоих исполнителях (`run` и `run_ssa`): при `Call`/`CallInd` — цель вычисляется (для `CallInd` читается варнод), **но управление не уходит**: волатильные слоты получают `synthetic(op_addr, slot)`, `rsp` не меняется, исполнение продолжается со следующей операции. `Return`/`BranchInd`/`Branch` наружу — как раньше (`Left`). Адрес операции вызова — адрес инструкции (`op.addr` / инструкция, породившая op — как в `BlockIr` уже известно).
  SSA: `build_ssa` на `Call`/`CallInd` после самого op записывает в каждый волатильный слот новое значение `Def { origin: Origin::Call, .. }` (как Entry-значение, но с источником «вызов»); `run_ssa` при исполнении `Call` присваивает этим значениям `synthetic(...)`. Печать `render_ssa`: `vN = CALL_RESULT rax` строками после `CALL` (формат — в задаче, зафиксировать в отчёте; CLI и MCP печатают одной функцией).

- [ ] **Step 1: Тесты первыми**

`call_test.rs` (интерпретатор): функция из трёх op: `mov rax, 1; call X; add rax, 2` собранная руками в `FuncIr` (как в `run_test.rs`); после `run` — `rax == synthetic(call_addr, rax) + 2`, `rbx` не тронут, `rsp` тот же, `Stop::Exit`; `run_ssa` на соответствующем `SsaFunc` даёт тот же `rax`. Плюс: два прогона дают одинаковый результат (детерминизм); `synthetic(a, s) != synthetic(a+1, s)`.

`ssa_call_test.rs`: `build_ssa` функции с вызовом: после `Call` каждый волатильный слот имеет новое определение `Origin::Call`, невол. (`rbx`) — нет; DCE не удаляет `Call`; чтение `rax` после вызова читает `Call`-версию, а не версию до вызова; мутационный тест — если `build_ssa` не определяет волатильные, оракул 2 (`compare_one`) расходится на функции «`mov rax,1; call; mov [DATA], rax`».

- [ ] **Step 2: Запустить** — FAIL.

- [ ] **Step 3: `clobber.rs` + исполнители + SSA + DCE** — по интерфейсу. В `run` (`lib.rs:250-258`): `Call`/`CallInd` — `let target = …; self.clobber(op_addr, bits)`; `bits` исполнителю нужен: `run(…, bits)`? Нет — `Machine` знает `reg_bytes`, но не режим; добавить `Machine::set_bits(u32)` (по умолчанию 64), `seed_machine` ставит. `run_ssa`: то же + записать синтетические значения в `Call`-определения. R11 (`call_merge_liveness_holds`) — сузить до не-волатильных слотов (рулинг B0-R1, в журнал).

- [ ] **Step 4: Ворота** — `cargo test -p vect-vir-interp -p vect-analysis -p vect-ir`; `cargo test -p vect-cli` — ожидания SSA-печати функций с вызовами обновить (перечислить в отчёте), `mirror_test` F зелёный без правок (одна функция печати); `cargo test -p vect-db --release` — `ssa_census`: `same` вырастет ещё (функции больше не `SameError` на вызове), `diverged` = 0 или расследование.

- [ ] **Step 5: Журнал** — `### Задача 3`: рулинг B0-R1, числа `same` по пяти образам после задач 2+3 (это метрика 1 целиком), формат печати `CALL_RESULT`.

- [ ] **Step 6: Commit** — `git commit -m "A call clobbers what the ABI says it clobbers, and the oracle walks past it"`.

---

## Task 4: Синтетический входной блок (A3b)

**Files:**
- Modify: `crates/vect-ir/src/ssa.rs` (`SsaBlock.synthetic: bool` или `SsaFunc.pre_entry: Option<BlockId>`), `crates/vect-analysis/src/ssa_build.rs` (вместо `EntryHasPredecessors` — завести блок без операций с `succs = [entry]`, `start = end = entry_addr`, и строить SSA от него), `crates/vect-vir-interp/src/ssa_run.rs` (вход по адресу выбирает `f.entry`, даже если два блока начинаются с одного адреса), `crates/vect-db/src/ssa_census_query.rs` (`render_ssa` печатает синтетический блок как `pre-entry:` без операций — или не печатает вовсе; выбрать: печатать одной строкой `; synthetic entry`, чтобы читатель видел), `crates/vect-decomp` не трогается
- Test: `crates/vect-analysis/tests/ssa_build_test.rs` (+тест), `crates/vect-cli/tests/ssa_real_image_test.rs` (функция wintrust64 `0x1800022f5`, которая отказывала `EntryHasPredecessors`, теперь строится)

- [ ] **Step 1: Тест первым** — функция «вход внутри цикла» руками: `A(entry): add rax,1; cmp rax,10; jl A; ret` — `build_ssa` даёт `Ok`, `f.entry` — блок без ops с одним преемником, φ для `rax` стоит в блоке A с аргументами (Entry-значение через синтетический блок, версия из A); оракул 2 на этой функции — `Same` на всех 32 состояниях (цикл конечен: `rax` от состояния — использовать `fuel`, при `Left`/топливе — `SameError` тоже принимается, но не `Diverged`). Плюс wintrust64 `0x1800022f5` через `vect_db`: `vir_ssa` — `Ok`.

- [ ] **Step 2: Запустить** — FAIL (`EntryHasPredecessors`).

- [ ] **Step 3: Реализация** — `Builder` заводит блок 0 = синтетический (без ops, `sealed` сразу), настоящие блоки — далее; преемники синтетического — `[entry]`; предшественники entry — `[synthetic] ++ старые`. `run_ssa`: старт — `f.entry` (синтетический), исполнение пустого блока — переход к единственному преемнику. `live_out_candidates` синтетического — пусто. `validate()` — принимает блок без операций. `ssa_census` `incomplete_reasons` теряет строку `ssa: на входной блок ведёт ребро…` (число таких функций — в журнал).

- [ ] **Step 4: Ворота** — как в задаче 3 плюс `vect-ir`.

- [ ] **Step 5: Журнал** — `### Задача 4`: сколько функций на пяти образах перестали отказывать, печать.

- [ ] **Step 6: Commit** — `git commit -m "A function whose entry sits inside a loop gets a synthetic front door"`.

---

## Task 5: Корпус round-trip: `xtask corpus`, `vect-symbols` (pdb2), ворота ≥ 99 %

**Files:**
- Create: `xtask/src/msvc.rs` (поиск `cl.exe`/`ml64.exe`/`link.exe`; `vcvars`-подобная среда через `VsDevCmd.bat`? Нет — звать компилятор с полным путём и `INCLUDE`/`LIB` из `vcvarsall.bat` через `cmd /c "vcvarsall.bat x64 && set"` один раз и кэш переменных), `xtask/src/corpus.rs`, `corpus/README.md`, `corpus/src/*.c` (12 файлов), `corpus/src/lua-5.4.7/` (скачать `https://www.lua.org/ftp/lua-5.4.7.tar.gz`, распаковать `src/` и `LICENSE`; `onelua.c`-подход не нужен — компилировать все `.c` кроме `lua.c`/`luac.c` в один exe с `lua.c` как main)
- Create: `crates/vect-symbols/Cargo.toml`, `crates/vect-symbols/src/lib.rs` (`pdb2`)
- Create: `crates/vect-db/tests/corpus_gate.rs`
- Modify: `xtask/src/main.rs` (подкоманды), `Cargo.toml` (`pdb2 = "0.10.2"`, `vect-symbols`)
- Commit: `corpus/build/*.exe`, `*.pdb`

**Interfaces:**
- Produces:
  ```rust
  // vect-symbols
  #[derive(Clone, Debug, PartialEq, Eq)] pub struct PdbFunction { pub addr: u64, pub len: u32, pub name: String }
  pub fn pdb_functions(pdb_bytes: &[u8], image_base: u64) -> Result<Vec<PdbFunction>, SymbolsError>;   // все Procedure-символы всех модулей + глобальные, addr = base + rva через address_map; отсортировано, без дублей
  ```
  `xtask corpus [--rebuild] [--only <name>]`: для каждого `corpus/src/<name>.c` (и `lua`) × `{x86, x64}` × `{Od, O1, O2}`: `cl /nologo /Zi /<opt> /Fe:corpus/build/<name>-<arch>-<opt>.exe /Fd:… <src> /link /DEBUG:FULL /PDBALTPATH:%_PDB%` (PDB рядом, имя фиксировано); без `cl.exe` — печатает «MSVC не найден, корпус из репозитория» и выходит 0. Матрица для lua — только `{x64, x86} × {Od, O2}` (размер). `corpus/README.md` — состав, лицензии (lua MIT — текст лицензии в каталоге), матрица, как пересобрать, размер.

- [ ] **Step 1: Тест первым** — `corpus_gate.rs`:
```rust
//! Ворота корпуса: функции, найденные VectRE, против PDB.
use std::path::Path;

fn corpus_pairs() -> Vec<(std::path::PathBuf, std::path::PathBuf)> { /* все corpus/build/*.exe с соседним .pdb */ }

#[test]
fn functions_match_the_pdb_on_every_corpus_binary() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut worst = 1.0f64;
    for (exe, pdb) in pairs {
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let base = img.parsed(&db).base();
        let truth = vect_symbols::pdb_functions(&std::fs::read(&pdb).unwrap(), base).unwrap();
        let found: std::collections::BTreeSet<u64> = vect_db::queries::functions(&db, img).iter().copied().collect();
        let hit = truth.iter().filter(|f| found.contains(&f.addr)).count();
        let share = hit as f64 / truth.len() as f64;
        eprintln!("{}: {hit}/{} = {share:.4}", exe.display(), truth.len());
        worst = worst.min(share);
        // Обратное: найденное, чего нет в PDB, — печатается (thunks, CRT), не судится в B0.
    }
    assert!(worst >= 0.99, "worst recall {worst:.4} < 0.99");
}
```
- [ ] **Step 2: Запустить** — FAIL (нет крейта/корпуса).

- [ ] **Step 3: `vect-symbols`** — по `pdb2` (`examples/pdb_symbols.rs` в исходниках крейта): `PDB::open(Cursor)`, `address_map()`, `debug_information().modules()` → `module_info(m).symbols()`, `SymbolData::Procedure(p)` → `p.offset.to_rva(&map)`, `p.len`, `p.name`; плюс `global_symbols()`. Тест в крейте: notepad64 PDB нет — тест на первом собранном `cond-x64-Od.pdb`: содержит `main`.

- [ ] **Step 4: Корпусные программы** — `corpus/src/`: `cond.c` (if/else цепочки, `&&`/`||`), `loops.c` (while/do/for, break/continue, вложенные), `switch.c` (плотный 0..9, разреженный, с проваливанием, диапазоны), `calls.c` (несколько функций с 0–6 аргументами, возврат int/long long/char, callee-saved использование), `recursion.c` (факториал, fib), `structs.c` (структуры по указателю, поля разных размеров), `arrays.c` (индексация, сумма, поиск), `strings.c` (свои strlen/strcpy, без CRT), `fptr.c` (таблица указателей на функции, вызов по индексу), `goto.c` (законный `goto` в исходнике — cleanup), `float.c` (double арифметика, сравнения), `bits.c` (сдвиги, маски, popcount руками). Каждый файл — `main` зовёт все функции с аргументами из `argc` (чтобы компилятор ничего не выкинул), возвращает сумму. Никаких `printf` (CRT-импорты не нужны; линкуемся с `/ENTRY:main /NODEFAULTLIB`? Нет — обычный `main` с CRT допустим, CRT-функции просто попадают в PDB как чужие модули и в `truth`; фильтр: оставить в `truth` только процедуры из модулей корпуса (`module.object_file_name` содержит имя нашего `.obj`) — так recall честный).

- [ ] **Step 5: `xtask corpus`** — сборка матрицы; lua: скачать tarball (`curl`), проверить sha256 (в `corpus/README.md`), собрать. Закоммитить `corpus/build/*` (проверить `.gitignore` — `target/` игнорируется, `corpus/` нет). Размер — в журнал (порог 60 МБ; если больше — lua только x64).

- [ ] **Step 6: Ворота** — `cargo test -p vect-db --release --test corpus_gate` (число в журнал: recall по каждому бинарю; если < 99 % — расследовать: обычно это `discover_functions` не видит функции, достижимые только через таблицу указателей — тогда это находка для B0 и правка `discover_functions` с тестом, или честная запись причины и порог по факту с рулингом).

- [ ] **Step 7: Журнал** — `### Задача 5`.

- [ ] **Step 8: Commit** — `git commit -m "A corpus with the truth attached: sources, MSVC, PDB, and the recall of our functions against it"`.

---

## Task 6: Корпус ловушек: `xtask traps`, ворота тотальности

**Files:**
- Create: `xtask/src/traps.rs`, `corpus/traps/{flatten.c, opaque.c, junk.asm, overlap.asm, pushret.asm, callpop.asm, seh.c, indirect.c, vm.c}`, `corpus/traps/driver.c` (main, зовёт всё)
- Modify: `xtask/src/main.rs`, `crates/vect-db/tests/corpus_gate.rs` (+тест ловушек)
- Commit: `corpus/build/traps-x64-Od.exe` (+pdb) и `traps-x86-Od`

**Interfaces:** `xtask traps` собирает `ml64`/`ml` объекты + C через `cl /Od /Zi` в `traps-<arch>-Od.exe`. Каждая ловушка — функция с известным поведением (возвращает вычисляемое из аргумента значение), чтобы оракулы 2/2′ имели что сравнивать в B2–B3.

- [ ] **Step 1: Тест первым** — в `corpus_gate.rs`:
```rust
#[test]
fn every_trap_function_yields_cfg_low_and_ssa_without_panicking_inside_budget() {
    for arch in ["x64", "x86"] {
        let exe = Path::new("corpus/build").join(format!("traps-{arch}-Od.exe"));
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let started = std::time::Instant::now();
        for &f in vect_db::queries::functions(&db, img) {
            let func = vect_db::queries::Function::new(&db, f);
            let cfg = vect_db::queries::cfg(&db, img, func);
            let low = vect_db::queries::vir_low(&db, img, func);
            let ssa = vect_db::queries::vir_ssa(&db, img, func);   // Ok или Err — оба законны; паника — нет
            eprintln!("{arch} {f:#x}: blocks {}, refused {}, ssa {}", cfg.blocks().count(), low.refused.len(), ssa.is_ok());
        }
        let budget = vect_decomp::Budget::for_profile(vect_decomp::Profile::Default);
        assert!(started.elapsed() < budget.wall * 10, "{arch}: {:?}", started.elapsed());
    }
}
```
и по одному именованному тесту на ловушку с адресом из PDB (`pdb_functions` по имени `trap_overlap` и т. д.): например, `trap_overlap` — CFG содержит два блока, начинающихся внутри одной инструкции друг друга (перекрытие) — утверждение по адресам из `.asm`; `trap_pushret` — `push imm; ret` — CFG заканчивает блок на `ret` (в B0 это правильно: цель не восстановлена, `BranchInd`), функция не «уходит» дальше; `trap_indirect` — таблица: `functions` содержит все цели таблицы (они в PDB); `trap_seh` — функция `trap_seh` есть в `functions`; `trap_vm` — CFG диспетчера содержит `jmp [table + r*8]` как конец блока; `trap_flatten`/`trap_opaque` — SSA строится (`Ok`).

- [ ] **Step 2: Запустить** — FAIL.

- [ ] **Step 3: Ловушки** — в каждой `.asm`/`.c` комментарий: что за ловушка, где именно ломаются статические инструменты, ожидаемое поведение функции. `overlap.asm` (x64):
```asm
; trap_overlap: переход в середину инструкции — байты `EB 01 | B8 ...` : jmp short +1 в середину `mov eax, imm32`,
; где со смещения +1 начинается настоящая инструкция. Возвращает arg+1.
PUBLIC trap_overlap
_TEXT SEGMENT
trap_overlap PROC
    mov eax, ecx
    jmp short $+3          ; в середину следующего слова
    db 0B8h                ; начало «mov eax, imm32», которое никогда не исполняется целиком
    inc eax                ; сюда прыгаем
    ret
trap_overlap ENDP
_TEXT ENDS
END
```
(смещения проверить в отчёте по листингу `ml64 /Fl`). `pushret.asm`: `lea rax, [target]; push rax; ret`. `callpop.asm`: `call $+5; pop rax; add rax, 8; jmp rax`. `junk.asm`: `jmp L; db 0FFh, 0FFh, 0C3h; L:`. `flatten.c`: цикл `for(;;) switch(state)` с 5 состояниями, вычисляет `x*3+1`. `opaque.c`: `if ((x*(x+1)) % 2 == 0) real else junk`. `seh.c`: `__try { *(volatile int*)0 = 1; } __except(1) { return x+7; }`. `indirect.c`: массив из 4 указателей на функции, `return tbl[x & 3](x)`. `vm.c`: байткод из 4 хендлеров (`push imm`, `add`, `mul`, `ret`) в `switch` по `code[pc++]`, вычисляет `(x+2)*3`; `driver.c` — `main` зовёт все с `argc`.

- [ ] **Step 4: `xtask traps`** — сборка: `ml64 /c /Zi` для `.asm` (x64) — для x86 версии `.asm` с 32-битными регистрами (`overlap32.asm` и т. п.) или inline `__asm` в C для x86 (MSVC x86 поддерживает `__asm`) — выбрать `__asm` для x86, отдельные `.asm` для x64; `cl /Od /Zi` для `.c`; `link /DEBUG:FULL`. Закоммитить результат.

- [ ] **Step 5: Ворота + журнал** — `cargo test -p vect-db --release --test corpus_gate`; журнал `### Задача 6`: что каждая ловушка делает с текущими ядрами (какие функции `functions` не нашёл — например цели `push/ret` — честно, это вход для B3 §5.2).

- [ ] **Step 6: Commit** — `git commit -m "Nine traps with known answers, so the decompiler is measured where others get stuck"`.

---

## Task 7: `xtask compare-ghidra` (опционально), закрытие

**Files:**
- Create: `xtask/src/ghidra.rs`, `xtask/ghidra/ExportFunctions.java` (headless-скрипт: экспорт функций (адрес, длина, имя, число `goto` в декомпиляте) в JSON)
- Modify: `xtask/src/main.rs`; `docs/superpowers/plans/2026-09-13-stage-b0-foundation.md` (раздел «Что даёт B0»); журнал; спек B §6.4/§7 — если что-то разошлось с фактом

- [x] **Step 1:** `xtask compare-ghidra <exe>`: если `GHIDRA_INSTALL_DIR` не задан или `analyzeHeadless` не найден — печатает «Ghidra не найдена, сравнение пропущено» и выходит 0; иначе запускает headless с `ExportFunctions.java`, читает JSON, считает: пересечение функций с нашими и с PDB, `goto` на 1000 строк у Ghidra (наш — с B4). Тест в `xtask` (unit): парсер JSON и расчёт долей на фикстуре.
- [x] **Step 2:** Прогнать на `corpus/build/lua-x64-O2.exe`, если Ghidra есть на машине (проверить `where analyzeHeadless.bat`); результат — в журнал; нет — пометка.
- [x] **Step 3:** Раздел `## Что даёт B0 и чего в нём нет` в этот план: три метрики с числами, рулинги (B0-R1 и что появится), размер корпуса, follow-ups (цели `push/ret`/`call/pop` — B3 §5.2; recall < 100 % — почему).
- [x] **Step 4:** Журнал `### Задача 7`, `## Итог`; ворота; `git commit -m "Say what B0 gives: an oracle that walks the whole function, a corpus with the truth, and traps with known answers"`.

---

## Что даёт B0 и чего в нём нет

Записано по итогам задачи 7 (HEAD ветки `stage-b`); числа — из журнала и
из прогонов на закрытии, команды названы при каждом.

### Три метрики стадии

**1. Оракул 2 идёт дальше первого глобала и первого вызова.**
`vectre ssa-census <image> --states 4`, `same` / всего функций. «До» —
база стадии (9777849): машина видела одну страницу `DATA`, вызов
останавливал обе стороны. «После задачи 4» — модель памяти образа,
модель вызова, ленивая память, синтетический вход, на прежнем списке
функций. «HEAD» — тот же оракул на списке функций после задачи 5
(обнаружение стало шире: указатели на код, таблицы, хвостовые вызовы).

| образ | до B0 | после задачи 4 | HEAD | расходятся |
|---|---|---|---|---|
| notepad64 | 81 / 451 | 301 / 451 | **365 / 525** | 0 |
| kernel32 (64) | 426 / 2602 | 1998 / 2602 | **2063 / 2671** | 0 |
| wintrust64 | 350 / 1571 | 895 / 1571 | **1135 / 1822** | 0 |
| wintrust32 | 209 / 925 | 797 / 925 | **1115 / 1255** | 0 |
| notepad32 | 53 / 259 | 226 / 259 | **358 / 400** | 0 |

После финальной волны исправлений (операнд с префиксом `fs:`/`gs:` —
не адрес образа, и `sane_function` больше не отбрасывает функцию с
прологом SEH или чтением PEB, известную только по указателю): kernel32
**2064 / 2672** (одна функция, `0x180059820`, читает `[gs:60h]`),
остальные четыре образа — те же числа; расхождений по-прежнему ноль, и
с проверкой оверлеев при согласии по отказу тоже.

Расхождений Low ≡ SSA — ноль на всех образах и на 32 состояниях
синтетики; нарушений живости у вызовов — ноль. Остаток «по отказу» —
три корзины; «согласие по отказу» значит ровно это: обе стороны отказали
одним и тем же текстом, и всё записанное в память до отказа — оверлеи
обеих машин (страница `DATA`, ленивая память, секции образа) — совпало
побайтно (финальная волна: до неё сравнивался только текст). Регистры и
xmm при отказе не сравниваются, а после места отказа функция не
проверена ничем. Корзины: `unmapped memory`
(только x64, только состояние «единицы»: чтение по `0xffff…ff` за потолок
адресного пространства — неканонический адрес, на котором процессор
поднял бы #GP), топливо (циклы по выдуманной памяти: `wcslen`/`strlen`,
обход списков — 5 000 передач управления на обеих сторонах поровну),
интринсики (`cpuid`/`rdtsc`/SSE, до которых прежде не доходили).
Время переписи выросло втрое (notepad64 0,8 → 2,2 с, kernel32 3,9 →
8,9 с в release): функции исполняются дольше, а не медленнее.

**2. `functions` против PDB на корпусе (ворота ≥ 99 %).**
`cargo test -p vect-db --release --test corpus_gate`. 72 маленьких бинаря
(12 программ × {x64, x86} × {Od, O1, O2}) — recall 100 % на каждом
(7–12 функций); lua: x64 Od 1086/1086, x64 O2 736/736, x86 Od 1085/1085,
**x86 O2 771/773 = 99,74 %** — худший бинарь. Два промаха — `luaE_warning`
и `checkcontrol`: на x86 нет `.pdata`, и `jmp` в первой инструкции
вызывающего неотличим от входа внутрь цикла; правило хвостовых вызовов
на x86 не включено намеренно (цена ложных функций выше). Ловушки: 15/15
(x64, с `trap_seh$filt$0`), 14/14 (x86). Точность судится теми же
воротами: каждый адрес сверх PDB (по всем модулям, включая CRT) обязан
быть thunk импорта, началом диапазона `.pdata` или целью прямого `call`,
лежащей строго внутри тела какой-то процедуры PDB (`_dtol3+0x48` в CRT
x86; одно «цель `call`» объясняло бы по кругу и выдуманную функцию —
финальная волна) — иначе ворота падают с адресом и первой инструкцией.
Первый прогон задачи 5 дал худший recall **8 %** (`fptr-x86-O2`): все
три причины
(функции только по указателю, вызовы из тел `case` за таблицей, хвостовые
`jmp`) были настоящими дырами обнаружения и закрыты в `discovery.rs`.

**3. Ловушки: CFG/Low/SSA для каждой функции, без паник, в бюджет.**
`every_trap_function_yields_cfg_low_and_ssa_without_panicking_inside_budget`:
все функции `traps-x64-Od.exe` (119) и `traps-x86-Od.exe` (85) дают
`cfg`, `vir_low`, `vir_ssa` за ≈1 с на оба образа при пределе
`Budget::for_profile(Default).wall × 10` = 20 с на образ; `catch_unwind`
нет. Что при этом честно обрезано (по тесту на каждую ловушку, адрес —
из PDB по имени): `pushret` — на `ret`, хвост `x + 2` вне графа;
`callpop` — на `jmp rax`, продолжение `here + 8` вне графа; `flatten` и
`vm` — на таблице переходов (CFG из четырёх блоков, тела шести
состояний/хендлеров снаружи; у `vm` покрыто меньше половины тела);
`seh` — тело `__except` дыра между входом и эпилогом. Полные и верные:
`overlap` (два блока, байт `B8` ни в одном), `junk` (`FF FF C3` вне
блоков), `opaque` (обе ветки на месте — сворачивать предикат B0 не
обязан), `indirect` (все четыре цели в `functions` через таблицу в
`.rdata`). Запуском проверено, что ловушки работают: оба exe возвращают
59 без аргументов и 71 с двумя.

### Рулинги стадии (из леджера, дословно)

- **B0-R1** (pre-recorded, applied in T3): with `Origin::Call` definitions
  for volatile slots, the A3 liveness gate R11 (`call_merge_liveness_holds`)
  applies only to non-volatile slots — a volatile slot's pre-call version
  is dead by the ABI once the call defines a fresh one. Why: the old rule
  existed because calls defined nothing; keeping it would flag every
  call. Cost if wrong: a DCE bug on a volatile slot before a call would go
  unnoticed by R11 (oracle 2 still catches it).
  *Примечание финальной волны (цитата выше — дословно из леджера, не
  правится):* последняя скобка неверна. Оракул 2 снятую перед вызовом
  запись аргумента **не** ловит: вызываемый не исполняется, а слот на
  возврате затирается синтетикой, так что на выходе разницы нет ни в
  регистре, ни в памяти. Живость версий, достигающих вызова, держит сам
  DCE — `root_all` перед каждым `Call`/`CallInd` в `passes/dce.rs` — и
  тесты `passes_test`
  (`a_call_inside_a_block_keeps_the_registers_reaching_it_not_only_the_blocks_end`,
  `a_call_in_a_merge_block_keeps_the_register_of_every_predecessor`).
  Тест оракула 2 `passes_a_call_outside_sees_the_registers_at_the_call`
  переименован в то, что он наблюдает:
  `passes_a_write_after_a_call_outside_wins_on_both_sides`.
- **B0-R2**: the callee pops the return address (`rsp += 8`/`+4` after
  the call, explicit op in SSA) — the lifter pushes the return address, so
  "rsp unchanged" in the brief was wrong; stdcall argument cleanup needs
  prototypes → B1. Cost if wrong: none observed (0 divergences).
- **B0-R3**: oracle 2 gets a LAZY memory model — a read of an unmapped
  address returns a deterministic `synthetic_mem(addr)` on both sides, a
  write to an unmapped address goes to the overlay; enabled by a Machine
  flag set only by `seed_machine` (oracle 1 vs remu64 keeps `Unmapped`).
  Why: oracle 2 checks Low ≡ SSA, not correctness vs hardware; both sides
  read the same address, so equality stays meaningful, and the oracle now
  verifies whole functions instead of stopping at the first unknown
  pointer. Cost if wrong: a lifter bug that reads a wrong address is
  invisible to oracle 2 — but it always was (oracle 1 owns that).

Кроме рулингов — два правила, принятые по находкам и записанные в
журнале: топливо считает передачи управления, а не операции (у Low и SSA
после DCE операций разное число, переходов — поровну); косвенный переход
и возврат в исполнителях с блоками — уход `Left(цель)`, куда бы ни вели
(там, где кончается известный CFG, останавливаются обе стороны).

### Корпус

78 бинарей в `corpus/build` с PDB рядом: 72 маленьких (12 программ ×
2 архитектуры × 3 уровня), 4 lua 5.4.7 (× {x64, x86} × {Od, O2}), 2
ловушек (× {x64, x86}, `/Od`, `/OPT:NOREF /OPT:NOICF`). На диске 40 МБ;
в git — `corpus/build` 4,5 МБ, весь `corpus/` 4,8 МБ (по
`git cat-file --batch-check=%(objectsize:disk)`; предел плана — 60 МБ):
`xtask/src/msf.rs` после линковки переписывает MSF плотно, `link.exe`
принимает такой PDB как вход. Сборка — `cargo xtask corpus [--rebuild]
[--only <name>]`, `cargo xtask traps [--rebuild]`; без MSVC — пропуск с
пометкой, ворота идут по закоммиченным файлам. Lua — `src/*.c` из
официального тарбола (sha256 приколочен в `corpus/README.md`), лицензия
MIT рядом.

### Ghidra как прибор (§6.4)

`cargo xtask compare-ghidra <exe> [--pdb <file>]` — Ghidra 12.1
(`D:\ghidra_12.1_PUBLIC`, Java 26), headless с
`xtask/ghidra/ExportFunctions.java`; Ghidra получает один exe без PDB —
сравнивается обнаружение, а не чтение символов. Правда — PDB (у notepad —
публичные символы с сервера Microsoft: 49 процедур + 467 публичных).
`goto`/1000 — по декомпиляту Ghidra первых 500 функций по адресу (у lua —
500 из 756; у остальных — все); наш столбец появится в B4.

| бинарь | наших | Ghidra | PDB | recall наш | recall Ghidra | ∩ | только у нас | только у Ghidra | Ghidra `goto`/1000 |
|---|---|---|---|---|---|---|---|---|---|
| lua-x64-O2 | 1233 | 810 | 777 | **777/777** | 759/777 = 97,7 % | 810 | 423 (405 фрагментов `.pdata` + 18 промахов Ghidra) | 0 | 9,22 (183 в 19 848 строках, 76 из 500 функций) |
| traps-x64-Od | 119 | 113 | 122 (15 ловушек) | **15/15**; 90/122 по всем модулям | 11/15; 86/122 | 111 | 8 (4 `ind_*`, 2 `.pdata`, 2 хвоста) | 2 (`here` из `callpop`, `_guard_check_icall`) | 6,08 (10 в 1645) |
| traps-x86-Od | 85 | 109 | 111 (14 ловушек) | **14/14**; 60/111 | 14/14; 80/111 | 77 | 8 | 32 (CRT: `__scrt_common_main_seh`, `__report_*` …) | 0,74 (1 в 1352) |
| notepad.exe (x64) | 525 | 518 | 516 | 512/516 = 99,2 % | 512/516 = 99,2 % | 518 | 7 (6 хвостов delay-load `jmp rax`, 1 путь ошибки `xor eax,eax; add rsp,38h; ret`) | 0 | 10,50 (208 в 19 811; 1 функция — таймаут 30 с) |

Столбец «только у нас» разложен на части (фрагменты `.pdata`, промахи
Ghidra, `ind_*`, хвосты) **вручную**, по спискам адресов из `--all`;
`compare-ghidra` печатает лишь общее число и долю начал `.pdata`.

Что это говорит. (а) На x64 Ghidra не ищет функции по указателям в
данных: 18 промахов на lua — ровно функции, до которых нет `call`
(`f_call`, `dothecall`, `closepaux` через `lua_pcallk`; `arith_*`,
`str_find`, `iter_aux*` из таблиц `luaL_Reg`; `getS`), и четыре `ind_*`
ловушки `indirect`; на x86 у Ghidra включён поиск таблиц адресов, и там
она их видит. (б) Наши 405 «функций» сверх PDB на lua-x64-O2 — фрагменты
`.pdata` с `UNW_FLAG_CHAININFO`, известная неточность B0 (ниже). (в) На
ловушках Ghidra печатает **неверный C без предупреждения**: `trap_pushret`
на x64 — `void FUN(void) { return; }`, на x86 — `return param_1;` (ответ
`x + 2` потерян — хвост за `ret` ни в одной функции); `trap_seh` на обеих
— `_DAT_00000000 = 1; return param_1;` (тело `__except`, `x + 7`,
потеряно, а запись по нулю напечатана как исполняемая); `trap_callpop` на
x64 — пятибайтовый thunk на `here`, продолжение ни в одной функции (на
x86 тот же приём она сворачивает верно: `return param_1 + 3`). `flatten`
и `vm` Ghidra разрешает целиком (`switch` в `do … while(true)`, 0 `goto`),
`overlap`, `junk`, `opaque` — верно; `indirect` — поток верен, но функция
напечатана `void`, результат вызова по таблице потерян. (г) На notepad64 декомпилятор Ghidra
не уложился в 30 с на `0x140013080` (1629 блоков, 45 КБ); наша SSA той
же функции — 0,15 с (`vectre ssa`, 44 557 строк). Полные выводы — в
журнале, задача 7.

### Чего в B0 нет — и кому это делать

- **Цели `push/ret` и `call $+5; pop; jmp reg`** (`trap_pushret`,
  `trap_callpop`): CFG обрезан на `ret`/`jmp rax`; B3 §5.2 читает
  `push imm; ret` и `lea r,[t]; push r; ret` как `jmp t`, а `rax = here + 8`
  вычисляет статически. Тесты `corpus_gate.rs` назовут момент.
- **Таблицы переходов в `recover_cfg`** (`trap_flatten`, `trap_vm`, тела
  `case` в lua): сегодня таблицы читает только обнаружение (корни
  просмотра); в CFG дуг от `jmp [table+r*4]` / `jmp rax` нет. B3 §5.2.
- **Фрагменты `.pdata` с `UNW_FLAG_CHAININFO`** (405 из 1065 записей в
  lua-x64-O2, 495 в wintrust64): `function_bounds` и обнаружение считают
  каждую запись функцией; честная правка — диапазоны функции как
  множество в `recover_cfg`. Стадия B.
- **Дуга SEH** (`trap_seh`): тело `__except` — дыра в CFG; ребро от
  таблицы областей — B3 §5.2.
- **Правило косвенных переходов по рёбрам, а не по опкоду** (ревью
  задачи 4): сегодня `BranchInd`/`Return` — всегда `Left`, даже на `exit`
  (`Left(exit)`, а не `Exit`); правило по опкоду равно правилу по дугам
  ровно до тех пор, пока `recover_cfg` не проводит от них дуг — это
  записано в доках обоих исполнителей (финальная волна). Когда B3 даст
  дуги от таблиц, `BlockIr` обязан нести преемников, правило — стать
  «нет дуги на цель → `Left`», и `run` с `run_ssa` переключаются одним
  коммитом. Проверка «ни одна корзина не изменилась» при введении
  правила (задача 4) делалась вручную сверкой `Stop` по функциям —
  долговечного артефакта (снимка `Stop` по функции) нет; завести его
  до B3.
- **Ревью задачи 2 (память образа)**: цикл по странице `DATA` в
  `compare_one` дублирует сравнение оверлеев (страница лежит в оверлее)
  — оставлен ради читаемого адреса, можно снять; тест сегментов не
  приколачивает, что `.rdata` read-only; страница `DATA` по `0x20000`
  может накрыть 32-битный PE с базой `0x10000` (детерминированно, страница
  побеждает сегмент — только заметка); `vect-image` зависит от
  `vect-vir-interp` ради одного `Segment` (реэкспорт через
  `vect-analysis` был бы чище).
- **Ревью задачи 3 (вызовы)**: `validate_no_forward_reads` не видит
  чтение `Call`-значения до его вызова (исполнитель отвечает
  `UndefinedValue`, а не `validate`); `NonCanonical` вместо `Unmapped`
  для чтения за потолок адресного пространства (99 отказов notepad64 на
  состоянии «единицы») — B1, кадр; `call_results()` пересчитывается на
  каждого вызывающего.
- **Ревью задачи 4 (синтетический вход)**: `unwrap_or(id)` в `Display`
  → `expect`; заголовок `vectre ssa` считает синтетический блок в «N
  блоков».
- **Ревью задачи 5 (обнаружение)**: `scanned` — одно множество на весь
  обход, и результат зависит от порядка корней (начало функции, совпавшее
  со слотом таблицы переходов другой, было бы исключено — не наблюдалось;
  финальная волна сортирует кандидатов из указателей, и порядок обхода
  корней из указателей от этого меняется — результат на пяти образах и
  корпусе тот же, но это проверено прогоном, а не доказано); `aimed_target` в тестах открывает файл до 32 раз;
  `sane_function` строит CFG кандидата, который `recover_cfg` потом
  строит заново как корня (финальная волна сняла повторы и запомнила
  отвергнутых — `rejected`, — но удачный кандидат по-прежнему обходится
  дважды); `looks_like_data` не исключает заголовок образа; ворота на
  якорь `Immediate32` (число, случайно равное адресу) — нет;
  структурный вариант `LiftError` вместо `Unsupported(String)` для
  «блок начинается внутри инструкции»; разбить `discovery.rs` на
  обнаружение и `tables.rs` (таблицы указателей, переходов, RVA) до B3
  (финальная рецензия).
- **Ревью задачи 6 (ловушки)**: `Msvc::sibling` в доке говорит про
  `ml.exe`, а `assemble` держит `ml64` жёстко.
- **Ревью задачи 7 (Ghidra)**: тонкое разложение «только у нас» на
  ловушках — вручную (см. под таблицей); `xtask` собирает `vect-db`
  ради тех же `functions`, что у CLI, — тяжёлая зависимость для
  вспомогательного бинаря.
- **`/OPT:NOICF` для стадии C**: сложенные `/OPT:ICF` функции делят один
  адрес на несколько имён и типов (`_matherr` и `__scrt_initialize_winrt`
  — три байта), правда о сигнатуре по адресу перестаёт быть однозначной.
- **Десятая ловушка `EB FF C0`** — `jmp short $-1` в собственный байт
  смещения (`FF C0` = `inc eax`): настоящее перекрытие, `recover_cfg`
  даёт два блока с общими адресами, `lift_function` отказывает. Добавить,
  когда B3 возьмётся за `Overlap`.
- **Хвостовые вызовы на x86** — два промаха lua-x86-O2 (`luaE_warning`,
  `checkcontrol`); правило «вне всех диапазонов» без `.pdata` не
  выражается.
- **Хвосты как функции**: на x64 правило хвостового вызова считает
  функцией код вне всех диапазонов `.pdata` — 6 хвостов delay-load и 1
  путь ошибки в notepad64, 10 в kernel32 (0,4 %); Ghidra их функциями не
  считает. Не ложь (у них есть адрес возврата), но и не функция PDB.
- **Соседний вызываемый `call f; f:`** пропускается как get-PC — верно
  только для `noreturn` `f`; задокументировать и закрепить тестом.
- **`mnemonic_and_dest` по тексту форматтера** (`push_ret_targets`) —
  приколотить тестом сегодняшние строки; переписать, когда `Decoded`
  получит операнды (стадия C).
- **`trap_opaque` тест** — нижняя граница; утверждать, что мёртвая ветка
  покрыта. Не-ASCII в комментариях `__asm` ловушек x86. Recall по всем
  модулям ловушек (90/122 x64, 60/111 x86 — CRT без `.pdata`-пути) — в
  журнале задачи 7.
- **Мелочи ревью задачи 1**: `exhausted()` ленив по стенным часам (док);
  `Meter` без метода для `egraph_nodes` до B2.
- **Не взято финальной волной по рулингу B0-R4** (первым встретит
  исполнитель B1): исключение заголовка в `looks_like_data`, порядок
  корней у `scanned`, структурный `LiftError`, ворота на `Immediate32`,
  ребро `vect-image` → `vect-vir-interp`, раскол `discovery.rs`.
- **Не в B0 по плану**: §5.2 эмуляция для CFG и §5.3 диагностика ловушек
  (типы `Diagnostic`/`Partial` готовы с задачи 1) — B3; сигнатуры против
  PDB — B1; `goto`/1000 у нас — B4.

---

## Самопроверка плана по спеку

| Спек B | Задача |
|---|---|
| §5.1 бюджет, `Partial`, диагностика — типы | 1 |
| §6.1–6.2 оракулы за первым глобалом и за вызовом (предпосылка 2′/2″) | 2, 3 |
| §9 B0: A3b пред-входной блок | 4 |
| §7.1 корпус round-trip, PDB, ворота ≥ 99 % | 5 |
| §7.3 корпус ловушек, ворота тотальности (§2 № 7 — на уровне CFG/SSA) | 6 |
| §6.4 Ghidra как прибор | 7 |
| §5.2 эмуляция для CFG, §5.3 диагностика ловушек | **не в B0** — B3 (типы готовы в задаче 1) |
