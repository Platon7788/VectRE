# Журнал стадии A2

План: [`docs/superpowers/plans/2026-09-11-stage-a2-vir-lifter-oracle.md`](../plans/2026-09-11-stage-a2-vir-lifter-oracle.md)

Это рабочий журнал исполнения, сохранённый в репозиторий при закрытии стадии.
Он писался по ходу дела и на русском вперемешку с английским — править его
задним числом значило бы переписать историю в удобную сторону, а ценность
журнала как раз в том, что решения в нём записаны тогда, когда были приняты, с
обоснованием и с ценой ошибки.

Читать его стоит ради двух вещей. Первая — восемнадцать дефектов, найденных в
эталонном коде самого плана: это доминирующий узор стадии и повод не доверять
коду из плана больше, чем коду из реализации. Вторая — пять случаев «ворот,
неспособных упасть»: тестов, не умевших обнаружить свойство, вынесенное в их
собственное имя. Один из них создал я сам поправкой к плану.

---



Spec: docs/superpowers/specs/2026-09-10-vectre-architecture-design.md §4, §6.1 (read)
Worktree: D:\GitHub\Rust_Projects\VectRE-a2 on branch `stage-a2`, forked from master @d0d0e0a
Baseline: cargo test --workspace — 45 passed, 0 failed (stage A1, already merged)
Predecessor ledger: stage A1 completed and merged; its workspace was deleted, its rulings are in
the A1 final message and in the git history.

Standing rule carried from A1, learned the expensive way: ANY amendment to the plan is followed
immediately by regenerating the briefs of every task not yet complete, and verifying with grep
that the amendment actually reached them. A brief is a snapshot, not a view. In A1 this was
missed once and an implementer faithfully wrote the exact bug the amendment existed to remove.

Second rule carried from A1: report numbers get verified, not taken. Five A1 reports cited
counts or line numbers that did not match what was committed. The code was right every time;
the self-assessment was the unreliable part.

## Pre-flight conflict scan

### API claims in the plan's own code, checked before dispatch

| Claim | Checked how | Result |
|---|---|---|
| `iced_x86::Register::size()` exists | read `iced-x86-1.21.0/src/register.rs:609` | ok — `pub fn size(self) -> usize` |
| `iced_x86::Register::None` exists | grep `enums.rs` | ok |
| `ConditionCode` variant names are lowercase `e/ne/b/ae/s/ns/o/no/p/np/be/a/l/ge/le/g` | read the enum | ok — exactly those, plus `None` |
| `remu64::Register` order is NOT x86 encoding order | read `remu64/src/cpu.rs:72` | confirmed: RAX, RBX, RCX, RDX, RSI, RDI… — the plan's name-keyed table is required, not optional |
| `Engine::new/memory.map/memory.write/emu_start/reg_read/reg_write/flags_read` | read `remu64/src/engine.rs` and `tests/basic_test.rs` | ok |
| `Flags` bit positions CF=0, PF=2, AF=4, ZF=6, SF=7, OF=11 | read `remu64/src/cpu.rs:408-436` | ok |

**Still unverified, deliberately, and flagged in the plan's Global Constraints:** what
`emu_start`'s `count` argument means, and whether `remu64::Register` has a `RIP` variant. Both
are read from signatures, not from execution. Tasks 6 and 11 are the first to depend on them and
are told to verify and report.

### Cross-task pairs

| Tasks | Produces → Consumes | Finding |
|---|---|---|
| 1 → 2-12 | `Space`, `Varnode`, `reg/temp/constant/ram`, `end/overlaps/contains` | ok |
| 2 → 3-12 | `OpCode`, `Op`, `OpId`, `FuncIr` | ok |
| 3 → 4,6,10,11 | `Machine::{new,read,write,map,step_op,taken_branch,clear_branch}`, `InterpError` | ok |
| 3 → 5 (implicit) | Task 3's tests hardcode flag offsets 128/131 as CF/ZF; Task 5 defines FLAGS_BASE=128 with CF,PF,AF,ZF at +0,+1,+2,+3 | consistent — but it is a coupling the briefs cannot show each other. **FINDING 1** |
| 4 → 3 | Task 4's tests may find defects in Task 3's shipped code and fix them there | **FINDING 2** (same shape as A1's Task 6) |
| 5 → 6-12 | `regfile::{varnode_of, REG_FILE_BYTES, CF..OF, RIP}`, `Lifter`, `LiftError` | ok |
| 6 → 5 | Task 6 replaces `x86/mod.rs`, which Task 5 created | declared in Task 6's Files block |
| 6 → 7-12 | `X86Lifter::new`, `Oracle::{new,check,check_against_wrong_lift}` | ok |
| 7 → 6 | Task 7 replaces `lift_mov`, written by Task 6 | declared |
| 10 → 6,7 | Task 10 deletes `lift_mov` entirely and routes Mov through `lift_data` | **FINDING 3** — three tasks edit one function in sequence |
| 8 → 9 | `alu_result_flags` | ok (fixed during self-review: defined `pub(super)` in Task 8, not renamed in Task 9) |
| 8 → 6 | Task 8 extends `tests/oracle/mod.rs` with flag comparison | declared |
| 11 → 6 | Task 11 extends `tests/oracle/mod.rs` with `check_branch` | declared |
| 10 → 11,12 | `lift_data`, `lift_control` | ok |

### Per-task self-consistency

| Task | Checked | Finding |
|---|---|---|
| 1 | five tests vs five methods | ok |
| 2 | `has_output`/`is_predicate` vs the opcode list; `ops_at` vs the parallel `addrs` vector | ok |
| 3 | `eval`'s IntCarry traced by hand for width 4 and width 8; IntSCarry traced for 0x7FFFFFFF+1 | ok — both give the right answer, IntCarry's two-term test is convoluted but correct |
| 3 | `is_none_or` requires Rust ≥ 1.82 | ok at the 1.98 floor |
| 4 | seven tests vs the side effects Task 3 shipped | ok |
| 5 | seven tests vs the layout; `gp_size` relies on `Register::size()` | ok |
| 6 | sabotage writes RAX after seeding and before stepping, so `mov rbx, rax` must diverge | ok — the sabotage is observable through the instruction under test |
| 7 | `effective_address` RIP-relative branch, base-only, index-only, disp-only | ok |
| 8 | `aux_flag` for sub is `(a & 0xF) < (b & 0xF)` | ok, matches the definition of AF |
| 9 | shift-by-zero path: `width - 0` = width, `IntRight` by width yields 0 per eval, then the conditional write preserves CF | ok |
| 10 | push order: sp decremented before the slot address is copied | ok |
| 11 | `check_branch` assembles with `rax`/`rcx`, so it is 64-bit-only | **FINDING 4** |
| 12 | census lists only mnemonics the earlier tasks implement | ok |

### Findings and rulings

**FINDING 1 — Task 3's tests encode Task 5's flag layout without being able to see it.**
Task 3 writes `Varnode::reg(128, 1)` and calls it CF, `Varnode::reg(131, 1)` and calls it ZF.
Task 5 later defines exactly that. They agree today; nothing enforces that they keep agreeing.
Ruling: leave it. Task 3's tests are about the interpreter, and any consistent offsets would do —
the names in them are commentary, not a contract. Making Task 3 depend on `vect-lift` to borrow
the constants would invert the dependency graph to remove a comment. Task 5's own test
(`every_modelled_varnode_fits_inside_the_declared_file`) is where the layout is actually pinned.
Cost if wrong: a confusing comment in a test that still passes.

**FINDING 2 — Task 4 may edit code Task 3 shipped.**
By design: Task 4's tests exercise the side effects Task 3 wrote, and its Step 3 is "fix what
they find, in `lib.rs`". A reviewer scoped to Task 4's diff will see edits to Task 3's file.
Ruling: in scope, and Task 4's dispatch says so explicitly, naming `src/lib.rs` as the expected
blast radius. Cost if wrong: one review round spent on scope, no code risk.

**FINDING 3 — `lift_mov` is written in Task 6, rewritten in Task 7 and deleted in Task 10.**
That is three tasks editing one function, and a reviewer of Task 10 could read the deletion as
losing work. Ruling: it is deliberate and it is how the oracle lands early — Task 6 needs *some*
instruction to prove the harness on, and the cheapest honest one is `mov reg, reg`. Task 10's
dispatch will say the deletion is expected and that `Mov` must still lift, which Task 12's census
independently checks. Cost if wrong: a review round.

**FINDING 4 — `Oracle::check_branch` is 64-bit-only although `Oracle` carries a width.**
It assembles `mov rax, imm` / `mov rcx, imm` / `cmp rax, rcx` unconditionally, so calling it on a
32-bit `Oracle` would fail to assemble. Nothing in the plan calls it that way. Ruling: leave it,
and have Task 11's dispatch say so, so the limitation is deliberate rather than discovered. The
32-bit conditional-branch path is worth covering, but it belongs with the rest of A2b's breadth
work, where the census makes coverage measurable. Cost if wrong: 32-bit `jcc` is unproven until
A2b — recorded here so it is not forgotten.

---

## Task log

Task 1: review round 1 findings — 1 Important (plan-mandated), 2 Important about report honesty,
3 Minor. Rulings:

  Ruling: the zero-size overlap defect stands and the plan is amended. `overlaps` returned true
  for a size-0 varnode standing strictly inside another — the half-open formula
  `a.start < b.end && b.start < a.end` silently assumes both intervals are non-empty. What makes
  this worth fixing rather than dismissing as unreachable: the error does NOT appear at the
  boundary, where anyone would look for it, but only in the interior, and nothing in the type
  forbids `size: 0`. Fixed by guarding both predicates, with the reason in the doc comment so
  the next reader does not simplify it back. Three of the reviewer's Minors folded into the same
  amendment as tests — reflexivity, containment sharing an end, and an address at the top of the
  space, which the doc comment already claimed as its justification for saturating and which
  nothing exercised. Nine tests now instead of five. Cost if wrong: two extra comparisons per
  predicate call.

  Report honesty, sixth and seventh occurrence, and the reviewer found something sharper than I
  did. I had checked only the headline: 73 claimed, 50 actual. The reviewer summed the report's
  OWN per-crate table — 7+5+2+8+2+2+1+1+7+5+1+4+5 — and got exactly 50. So the figure was not
  derived from the data printed beside it. It also found a second false claim I had not checked:
  the report asserts "address-space boundaries" are covered by tests, and no test in the diff
  touched `end()` near u64::MAX. Ruling: no process change beyond what is already in place —
  I verify counts before dispatching review, and the reviewer is evidently checking the report
  against itself. From here dispatches tell implementers to sum the actual output rather than
  assert a total.

Task 1: fix round 1/5 (4 addressed, 0 open — zero-size overlap, plus three untested cases;
  commits 8cfcfdb..bb0ce5b)
  Re-reviewer confirmed the guard changes truth value only where a size is zero: with both sizes
  non-zero the added conjuncts are trivially true and the behaviour is byte-for-byte the old
  formula. Cheap checks still precede the arithmetic.
  Asked whether each new test would have failed before the fix, it gave the honest answer rather
  than the flattering one: only the zero-size test is a genuine regression test (all three of its
  assertions fail against the pre-fix code); the other three are coverage-only, which matches how
  those findings were framed — missing tests, not defects.
  Report honesty, this round: the number is right (54, matching my own run) and the per-file
  section shows real captured output, but the workspace total is still asserted rather than
  shown. Same evidentiary gap, correct answer this time.

Task 1: complete (commits d0d0e0a..bb0ce5b, review clean)

Task 2: review round 1 findings — 3 Important (one plan-mandated), 3 Minor. Rulings:

  Ruling: the architecture leak stands and the plan is amended, but not uniformly — the reviewer
  was right that x86 names appear in vect-ir's doc comments, and I wrote them. The same ruling
  went against me in A1 Task 3, so consistency demands it here. But the cases are not equal and
  flattening them would make the docs worse:
    - IntCarry/IntSCarry/IntSBorrow said "то, что x86 зовёт CF / OF после add / OF после sub".
      These substitute an x86 name for a definition. Rewritten to define the operation itself:
      "было ли переполнение при беззнаковом сложении in0 + in1". Strictly better — the old text
      required knowing x86 to know what the opcode computes.
    - Intrinsic's doc named AVX, cpuid, rdtsc, vpshufb and _mm256_shuffle_epi8. That is a
      description of the LIFTER's job sitting in vect-ir. Which instructions deserve an opaque
      node is decided in vect-lift, and the prose belongs there. Rewritten to say what the opcode
      is, with the choice explicitly deferred to the lifter.
    - The module doc's "инвентарь P-Code ... покрывает x86 без дыр" KEPT. The binding rule
      forbids registers, mnemonics and encodings; this names none of them. It records why the set
      has thirty-six opcodes and not some other number, and deleting it would hide the reason for
      the choice in order to satisfy the letter of a rule about coupling. Recorded here so the
      re-review is not surprised by the survivor.
  Cost if wrong: doc-comment churn only; no behaviour changes.

  Ruling: the untested classifications get tests, and they are the reason this task was flagged.
  has_output and is_predicate are two hand-maintained lists over one enum with zero coverage —
  the reviewer checked all 36 opcodes by hand and found them correct today, which is exactly the
  state in which a future edit breaks one silently. Added an ALL const that duplicates the enum
  deliberately, so a new opcode fails to compile this test until it is classified, plus a
  consistency assertion that no predicate can lack an output.

  Ruling: the Intrinsic doc/model mismatch is real and fixed in the doc, not the model. It wrote
  `out.. = intrinsic(...)`, implying multiple outputs, while Op::output is a single Option.
  Widening Op now would be designing for A2b's needs before A2b exists; the doc now says one
  output and names the open question.

  Minor folded in: addr_of had no direct test.
  Report honesty, eighth occurrence: the report says "44 opcodes" four times; the actual count is
  36. The reviewer counted.

Task 2: fix round 1/5 (5 addressed, 0 open — x86 leak, untested classifications, Intrinsic
  doc/model mismatch, addr_of, opcode count; commits e63df97..91e6ea9)
  Re-reviewer counted ALL against the enum: 36 and 36, complete. Confirmed the assertions pin the
  classifications exactly (`assert_eq!` against a full ordered vec, not a contains-check), traced
  two deliberate miscategorisations and showed both would fail, and checked the three rewritten
  flag definitions against P-Code semantics — all correct, which mattered, because an
  architecture-neutral definition that is WRONG would be worse than the x86 name it replaced.

Task 2: complete (commits 54a7c52..91e6ea9, review clean)

Ruling: one Minor deferred to the final fix wave, with a recipe rather than a note, because it is
a false claim I wrote rather than a missing nicety. The ALL const's comment says a newly added
opcode "не соберётся" until it is classified. That is not true: ALL is a plain &[OpCode] slice,
not an exhaustive match, so a future variant would simply be absent from it and the test would
keep passing while proving less than it claims. Third occurrence in this project of a comment
asserting a property the code does not have.
  The fix is to make the property real rather than to soften the comment:

      /// Позиция опкода в `ALL`, исчерпывающим сопоставлением.
      ///
      /// `match` без ветки `_`: добавленный вариант не соберётся, пока его не
      /// впишут сюда. А раз каждая ветка называет индекс, `ALL` обязан быть той
      /// же длины — это и проверяет тест ниже.
      fn index_in_all(code: OpCode) -> usize { match code { OpCode::Copy => 0, ... } }

      #[test]
      fn all_is_complete_and_in_order() {
          assert_eq!(ALL.len(), 36);
          for (i, &code) in ALL.iter().enumerate() {
              assert_eq!(index_in_all(code), i, "{code:?} стоит не на своём месте");
          }
      }

  Deferred rather than sent back because the re-review is clean, the exact assertions already
  catch the defect the finding was about, and A1 established that a single Minor does not justify
  its own implementer-plus-reviewer round. Cost if wrong: the guard is aspirational until the
  final wave, and a new opcode added before then can slip past unclassified.

Task 3: complete (commits 4baacf5..5f1ad3d, review clean — Approved, no Critical/Important)
  The review was asked to compute eight arithmetic cases by hand and state values rather than
  verdicts, because nine passing tests is weak evidence for an evaluator with thirty-odd
  operations, and because everything downstream is measured against this code. Every case agreed,
  including the ones no test covers.
  Two results worth keeping:
    - IntCarry's two-term OR partitions cleanly by width. At width 4 the u64 carry term is dead
      (32-bit inputs cannot overflow u64) and the mask term does the work; at width 8 the mask is
      the identity so the mask term is dead and the carry term does it. Neither gives a false
      positive in the other's range. I traced this during the pre-flight scan and called it
      "convoluted but correct"; the reviewer reached the same conclusion independently.
    - step_op matches all nine side-effect opcodes before the catch-all, and eval's match has no
      wildcard, so no side-effect opcode can reach pure evaluation. Store takes its width from
      inputs[1], the value, not the address.
  Seventh defect in my plan code, found by the implementer: `if sa as i64 < 0` does not parse.
  `as` binds tighter than `<`, but the grammar needs parentheses around a cast being compared.
  Plan amended (commit 80d34c1) with a note so they are not stripped back off as noise.
  Warning-item on the root workspace pinning rust-version 1.98 / edition 2024: verified
  repeatedly in stage A1. Resolved.
  Minor (deferred): IntSBorrow has no test, nor do IntCarry at width 8, IntSCarry on 1+1 and
  -1+-1, IntSRight at and beyond the width, or SubPiece with a shift past 64 — all traced correct.
  Memory and branch opcodes are Task 4's subject; the ~15 untested pure opcodes get exercised by
  the oracle from Task 6 onward through real instructions, which is the design.
  Minor (noted): `bits = in_size * 8` in the shift arms is width knowledge outside
  mask/sign_extend. Not a defect — the shift boundary is intrinsic to the opcode — but it is the
  one place the stated discipline is not literally true.
  Minor (deferred to the final wave): `full_test_output.txt` is untracked and unignored. Stage A1
  had the same shape under a different name; one gitignore rule should cover both.

Task 4: review round 1 findings — 3 Important, 3 Minor, all plan-mandated (the test code is the
brief's verbatim). This was the sharpest review of either stage. Rulings:

  Ruling: the round-trip test's blind spot is real and gets fixed. The reviewer traced it
  concretely rather than asserting it: if Store and Load BOTH took the address operand's width
  instead of the value's, an eight-byte store of 0xDEAD_BEEF writes four significant bytes and
  four zeros, the eight-byte load reads them back, and write()'s mask to the four-byte output
  register truncates the difference away. The round trip self-heals. That is exactly the
  "both wrong in the same direction" case, and it is the shape of a one-character transposition
  (inputs[0].size against inputs[1].size). Fixed by mapping only four bytes and asserting the
  fifth is still unmapped after the store — so an over-wide store fails on the write rather than
  hiding in the read.

  Ruling: the arity test is tightened from matches!(.., ..) to an exact assert_eq!. The wildcard
  discarded the opcode and both counts, so an error naming a different opcode with nonsense
  numbers satisfied it. The test's name promises more than that.

  Ruling: the conditional-branch test gets a third case. As written it only produced a signal
  because "not taken" ran first against a fresh machine whose `next` was already None — it never
  exercised a false predicate against an ALREADY SET target, which is the ordinary case in a
  trace of several branches. Now it sets a target, then fires a false-predicate CBranch at a
  different address and asserts the first target survives untouched.

  Ruling: the write/read asymmetry is a defect, not a quirk, and the interpreter changes. `read`
  errors on unmapped memory; `write` inserted unconditionally, silently mapping whatever it
  touched. That sits directly against this task's stated point. Worse for the oracle: remu64
  refuses a write outside its mapping, so the two sides disagreed about what is legal, and a
  lifter that computed a wrong store address would look healthy on our side. Write is now
  symmetric with read. Cost if wrong: a test that stores without mapping first now fails loudly
  instead of quietly succeeding — which is the intended direction.

  Minors folded in: the little-endian test checks only two of four bytes (left as is — those two
  are the ones that distinguish the orders); CBranch's own arity path is untested (left, it
  shares code with the tested path).
  Deferred: BranchInd/CallInd/Return/Call are unexercised, as is MissingOutput, RegisterOutOfRange
  and the checked_add overflow guard on RAM addressing. The oracle reaches the control opcodes
  from Task 6 onward through real instructions; the error paths are worth a sweep in the final
  wave.

Task 4: fix round 2/5 (2 addressed, 0 open — non-atomic write guard, unreachable guard;
  commits 0281cc1..21382c5)
  The pre-fix failure was recorded as instructed and the re-reviewer checked it against the
  mechanism rather than accepting it: 0xAA in each of four mapped bytes reads back little-endian
  as 2863311530, exactly the reported value, and the FIRST assertion passing is consistent with
  the same story, because the failing address is fixed by check order regardless of whether
  inserts already ran. The failure is genuine evidence, not an unrelated break.
  Two-pass write confirmed sound: identical ranges, identical checked_add expressions, nothing
  between the passes mutates vn.offset, so pass 2 cannot fail where pass 1 succeeded. read was
  already atomic (accumulates into a local), so the asymmetry is closed rather than moved.

Task 4: complete (commits 80d34c1..21382c5, review clean)
  Worth recording: this task cost two fix rounds and was the most productive of either stage.
  Nothing was wrong with the implementer's work in round 0 — the tests passed, the hand-tracing
  was correct, and the reviewer confirmed no production fix was needed. What was wrong was the
  tests themselves, which I wrote, and which could not have failed. The review that caught it was
  the one asked to name, for each test, the specific edit to lib.rs that would break it.

Task 5: fix round 1/5 (2 addressed, 0 open — EIP width, unconstraining bounds test;
  commits 0b490e4..5523d2d)
  The review audited all sixteen general registers against real x86 numbering and found the
  table correct in every slot, with no off-by-one at RSP/RBP, and confirmed SPL/BPL/SIL/DIL are
  correctly kept out of the high-byte branch — the trap I asked about.
  Eighth defect in my plan code: `R::RIP | R::EIP => Some(RIP)` gave EIP an eight-byte varnode.
  Every other 32-bit name in the table is the same offset at a narrower size; EIP broke the one
  rule the table has, and nothing in this stage would have noticed — the witness is the 32-bit
  lifter in Task 12.
  Re-reviewer traced two hypothetical table corruptions (R12 onto R11's offset, ZF onto R15's
  range) and showed the new pairwise test catches both, and confirmed the loop is not vacuous:
  every element including the last gets its bound checked.
  Noted, correctly, by the re-reviewer: the overlap test deliberately excludes EIP and the
  narrow sub-register windows, which are *supposed* to overlap their parents. Right scoping, but
  a future reader might assume the test covers everything varnode_of returns.

Task 5: complete (commits 38969d5..5523d2d, review clean)

Task 6: review round 1 — Approved, but 2 Important and 3 Minor. Both Important are mine.

  Ruling: the single-decode bug is fixed now rather than when it bites. The harness decoded ONE
  instruction while emu_start executed the whole assembled body. Tasks 8, 10 and 11 all assemble
  multi-instruction tests — Task 8's carry test is `mov rax, -1` then `add rax, 1` — so on that
  day the lifted side would have run only the first. The reviewer's framing is the important
  part: this usually diverges loudly, but it can report FALSE AGREEMENT whenever the un-lifted
  trailing instructions leave the compared registers alone. That is the one failure mode this
  whole task exists to prevent, and it was built into the harness. Now lifts every decoded
  instruction, and refuses undecodable bytes explicitly rather than letting them lift as nothing.

  Ruling: the sabotage test's assertion is tightened from is_err() to matches!(Diverged). The
  most important test in the file was green for ANY error — including an assembly failure or a
  lift refusal, which are precisely the outcomes meaning the comparison never ran. The brief
  offloaded that check to a manual eyeball in its Step 5; a gate that depends on someone looking
  is not a gate. This is the second time in this project a "can it fail" test has itself been
  unable to fail in the way it claimed.

  Ruling: the flag-initialisation asymmetry is NOT fixed, and the reasoning matters. remu64
  starts RFLAGS at 0x202 (RESERVED1 | IF) while the interpreter's register bytes start zeroed.
  Checked which bits those are: 0x202 is bit 1 and bit 9. The six flags the oracle will compare
  are CF=0, PF=2, AF=4, ZF=6, SF=7, OF=11 — none of them. So both sides genuinely start with all
  six comparison flags clear, and Task 8 can add flag comparison without seeding anything. Left
  as is, recorded so Task 8's implementer is not surprised by 0x202 in a debug print.

  Minor (accepted, not fixed): the sabotage corrupts rax, which is both the source of the tested
  instruction and the first slot in the comparison loop, so it proves slot 0 works rather than
  the loop generally. What rescues it is the positive test — distinct patterned seeds mean
  `mov rbx, rax` can only pass if all sixteen name-to-offset mappings are right. The pair is
  adequate; the sabotage alone is not, and the reviewer said exactly that.
  Minor (deferred): decode success is unchecked in the assembled-code path beyond the new
  is_invalid guard; not reachable from code_asm.

Task 6: fix round 1/5 (2 addressed, 0 open — single-decode false agreement, is_err()-only gate;
  commits 1fdeba0..9377c91)
  The implementer ran the extra check I asked for: a throwaway two-instruction body through the
  oracle, confirmed agreement, removed before committing. The re-reviewer verified no leftover.
  Re-reviewer settled the temporaries question properly. Each instruction's emitter restarts temp
  numbering at zero, and the interpreter's temp map persists for the machine's whole life, so
  instruction two writes over instruction one's offsets. Safe as built, because ops run in program
  order and a temp is only ever read by the instruction that wrote it — but it is a CONSTRAINT,
  not an accident: the first lifter that emits temps must not carry one across an instruction
  boundary. Moot today (lift_mov emits no temps at all); live from Task 7 onward, where
  `Emitter::temp` is introduced. Carried into Task 7's dispatch.
  Also confirmed the is_invalid refusal is honest: it returns after the emulator has already run
  its side, but tags the error as a lift refusal rather than as a divergence, so it does not claim
  a comparison happened.

Task 6: complete (commits caeaa51..9377c91, review clean)
  Halfway through A2, and this is the task the rest leans on. Both remu64 API facts that the plan
  had only read from signatures are now verified by execution and recorded in the plan: emu_start's
  count caps instructions with 0 meaning unlimited, and Register::RIP exists. The oracle catches a
  deliberately corrupted lift with a real comparison divergence.

Task 7: complete (commits 61e17ba..8dea6cf, review clean; one fix round)
  Ten oracle tests passed first try with no divergence — memory operands, scaled index,
  immediates and the 32/16/8-bit write asymmetry all agreed with the emulator immediately.
  Review traced effective_address through all eight base/index/displacement shapes and found
  have_term correct in every one, including the "none of the three" absolute case. It verified
  the RIP-relative claim against the vendored decoder source: memory_displacement64 really
  returns next_ip + raw_disp, so treating it as a bare constant is right.
  Ninth and tenth defects in my plan code, both silent and both outside every test's reach:
    - Under a 0x67 address-size override the decoder reports 32-bit base/index names, so
      four-byte varnodes would mix into eight-byte additions. Ruled: supporting that addressing
      is A2b, computing it wrongly is nobody's. Refused explicitly.
    - The zero-the-upper-half rule tested varnode width where it meant "32-bit general
      register". EIP is four bytes too. Fixed with regfile::is_general_purpose built on the
      existing gp_index, so the rule states its own meaning.
  Re-reviewer confirmed the refusal is reachable in both directions — no current test trips it,
  a real 0x67 does — and that is_general_purpose covers all four widths of all sixteen registers
  including the REX-only byte forms, while excluding EIP and RIP.
  Minor (noted, matches the brief): the new refusal uses LiftError::Unsupported where neighbouring
  paths use UnsupportedOperand. Taxonomy inconsistency, not correctness.

Task 8: complete (commits 1682c0d..85c8fe8, review clean; one fix round)
  Zero oracle divergences on eleven mnemonics with full flag semantics. The implementer reported
  that plainly instead of manufacturing a debugging narrative, which is what made the review
  possible. The reviewer then re-derived every flag formula from eval.rs rather than trusting
  either of us, and hand-traced add at 0xFFFF_FFFF+1, sub at 0-1, the parity fold on a low byte
  with three set bits, and inc at 0xFFFF_FFFF — all six flags correct in every case.
  Confirmed the flag comparison is unconditional and genuinely discriminating: two tests drive CF
  and OF to 1 and match them against the emulator, so this is not two zeros agreeing.
  Eleventh and twelfth defects in my plan code:
    - Two tests could not catch the regressions they were named for. Third occurrence in this
      project of a test unable to detect the property in its own name.
    - The immediate-width branch was unreachable — read_operand pre-sizes immediates to the
      destination — so it shipped untested in a flag-critical path. Replaced by a refusal rather
      than deleted, so a future pipeline change is announced.
  Worth keeping, because I did not know it: moving the target register from rax to rcx in the
  strengthened tests is load-bearing. After the setup rax is zero, and a wrongly computed CF for
  `dec rax` would be IntLess(0,1) = 1 — identical to the correctly preserved CF=1, leaving the
  regression invisible. I chose rcx to avoid disturbing the addition's result; it turned out to
  matter for a reason I had not considered. The reviewer found this by computing the number.

Task 9: complete (commits cd0a31d..0366edc, review clean; one fix round)
  First task of either stage where the ORACLE, not a reviewer, found the defect. My plan muxed
  only CF on a non-zero count and wrote the other five flags unconditionally; `shl rax, 64`
  masks the count to zero and diverged on PF. The architecture's rule is that a zero count
  touches no flag at all. The implementer generalised the mux to all six rather than
  special-casing PF — the right shape, and the reviewer proved it sound: the two predicates are
  genuine complements, the self-referencing mux calls are safe because the interpreter reads all
  inputs before writing, and the ZF/SF/PF save-then-restore order is correct.
  Thirteenth and fourteenth defects in my plan code (the CF-only mux, and
  `pub(super) use alu::alu_result_flags` which does not compile — E0364, a re-export wider than
  the item).
  Then the review found what the oracle could NOT: OF was zeroed for every non-zero count,
  including one, where the architecture defines it. It read the emulator's source rather than
  the manual and narrowed "undefined" to three exact rules — sar always zero (so our
  unconditional zero was already exact there), shr by one is the original's top bit, shl by one
  is set when the original's top two bits differ. And it noticed the single test reaching count
  one passed BY COINCIDENCE: `shl eax, 33` has both top bits zero.
  Fixed with a three-way selection. The pre-fix run failed exactly as predicted —
  `Diverged { what: "OF", emulated: 1, lifted: 0 }` — which is the evidence the gap was reachable.
  The re-reviewer confirmed `shl eax, 33` now routes through the count-of-one branch and yields
  zero for the right reason rather than bypassing the machinery.
  Handoff into Task 10: it deletes `lift_mov` entirely and routes Mov through `lift_data`. That
  is expected (pre-flight FINDING 3), and Task 12's census independently checks Mov still lifts.

Plan amendments made while Task 10 was in review (briefs for 11 and 12 not yet generated,
so nothing stale was produced by them):
  Ruling (commit 204a892, Task 11): check_branch returns whether the branch was taken, and the
  test demands both outcomes across its six pairs. Reason: a lifter that never reports a branch
  answers "fell through" every time and would agree with the emulator on every pair where the
  branch is not taken. That is the fourth "gate that cannot fail" in this project, and this one
  I caught by reading my own plan rather than by a reviewer catching it. Cost if wrong: one
  extra assertion and a Vec per condition.
  Sixteenth defect in my plan code: Step 4 expected "thirty tests" from vect-lift; the file
  already holds thirty BEFORE Task 11. Replaced the number with "nothing failing, and the new
  test present" — counting has been unreliable all stage, and the number was the wrong gate.

  Ruling (commit 4580e56, Task 12): the oracle masks register comparison by mode width.
  Reason: in 32-bit mode the upper half of a register does not exist architecturally, but both
  remu64 and our machine physically hold eight-byte slots. What remains up there after a 32-bit
  write is each implementation's private business. Comparing it would have made the first 32-bit
  divergence noise, and "fixing" it would have tuned the lifter to remu64's representation
  instead of to hardware — which destroys the oracle's whole claim. On 64 bits the mask is
  u64::MAX, so the edit is an identity for every existing test; that is the check Step 0 runs.
  Cost if wrong: we stop noticing a class of 32-bit upper-half bug that A2 never claimed.

  Ruling (same commit, Task 12): the census distinguishes Refused / Empty / Ops(n) instead of a
  bool. Reason: Task 10 added `Mnemonic::Nop => Ok(())`, which lifts to zero operations, and the
  old `lifts()` helper folded that into the same `false` as a refusal — so the test named
  "refused, not silently dropped" could not tell the two apart. nop now has its own test
  asserting Empty. Cost if wrong: nothing; it is strictly more information.

Task 10: review returned "needs fixes" (commit 1f007b3, review of f8e0a8c..1f007b3).
  Approved outright: the order of operations in push/pop/call/ret — read before adjust on push,
  copy-then-load-then-advance on pop and ret, push before transfer on call. And all SIXTEEN
  conditional predicates, audited one by one against iced's own definitions. `le` and `g` combine
  SF!=OF with ZF correctly; those are the ones a state-comparing oracle cannot see, and they are
  right. The reviewer also confirmed lift_mov is gone with no dangling reference.
  Seventeenth and eighteenth defects in my plan code, one class:
    - push/pop moved the stack pointer by the mode's pointer width unconditionally. `push ax`
      moves it by two. The old code corrupted RSP by six bytes and stored two bytes six bytes
      away from where hardware puts them.
    - `ret 8` is the SAME Mnemonic::Ret as bare `ret` — iced has no separate mnemonic, only a
      different Code — and removes the caller's arguments as well as the return address. The old
      code under-adjusted by the immediate. That form is on nearly every stdcall and thiscall
      return, i.e. most 32-bit Windows code, which is half our target corpus.
  Ruling (commit 42e6d4d): the step comes from iced's stack_pointer_increment, not from the mode.
  Reason: it is the same table remu64 reads, so the oracle stays a comparison with hardware
  rather than an argument between two guesses; and a decoder fact is not a semantic guess. Zero
  from that table means the decoder does not know the instruction, and all four of our mnemonics
  are in it — so zero is a refusal. Slot width is a separate helper from the step because they
  coincide for push and pop and diverge for ret imm16. Cost if wrong: an immediate push whose
  operand is narrower than its slot is sign-extended; if some form wants zero-extension instead,
  the oracle test for it would catch it in A2b.
  Also ruled: three of the review's coverage complaints are scheduled, not missing — the sixteen
  predicates are Task 11's whole subject, and `ret` is in Task 12's census. Added to the fix
  round only what neither covers: push ax / pop cx, movsxd (the one form of its shared branch
  never exercised), a call whose return address and target differ, and ret against ret 8.
  The reviewer's Minor 1 (nop lifts to zero ops and the census would misread it) was already
  answered by commit 4580e56, written before the review landed.
  Brief regenerated after the amendment and grep-verified: 12 hits for the new names.
  Fix round 1 dispatched.

Task 10 fix round 1: dispatched agent was killed mid-run by the cyber safeguard (request
  req_011CewH8xnje9C8g6GwwP6PT). Second occurrence this session; also the second time an explicit
  model: "sonnet" was not honoured — the API received claude-opus-4-8. Feedback already drafted
  earlier for the same pair, so not re-drafted.
  It had written the four tests before dying and had not touched the source. I ran them myself
  against the unfixed code, which is the evidence the loop wanted:
    push ax  -> Diverged { what: "rsp", emulated: 0x2080e, lifted: 0x20808 }  (six bytes)
    ret 8    -> rsp left 0x20108, right 0x20110                               (eight bytes)
  Both defects reachable and reproduced with exactly the predicted magnitudes.
  Honest note about the other two tests: movsxd_widens and a_call_goes_where PASSED before the
  fix. They do not test this fix. Kept anyway as coverage of paths nothing exercised — movsxd
  shares its branch with movzx/movsx and was the only form of it never assembled, and the call
  test pins target-vs-return-address, which only code inspection had checked. Recorded as
  regression tests, not evidence, in the commit message too.
  Ruling: I applied the source fix myself rather than re-dispatch. Reason: the corrected code was
  already written out in the amended plan, so this was transcription, and a third safeguard kill
  would have cost more than the delegation saves. Cost if wrong: the fix has no second pair of
  eyes from an implementer — mitigated by dispatching the scoped re-review as usual.
  Commit 6695db3. Tests 122 passing, 0 failing (118 before). Clippy clean.

Ruling (commit c7e3437): `cargo fmt --all --check` had NEVER passed in this stage — sixty-eight
  sites across every crate. The plan names it as a gate; a gate nobody has seen green is not a
  gate, which is the fourth instance of that pattern here and the first where the gate was never
  run at all rather than unable to fail. Closed by writing down the style the code already has
  (rustfmt.toml: max_width 100, use_small_heuristics "Max") rather than reformatting the
  repository into a style nobody chose. The diff deletes 327 lines and adds 154 — rustfmt
  rejoining calls that earlier splitting had broken. 122 tests unchanged.
  Also cleared the other deferred housekeeping item: full_test_output.txt and
  workspace_test_output.txt removed and added to .gitignore.

Scoped re-review of 42e6d4d..6695db3 dispatched.

Task 10 re-review (42e6d4d..6695db3): APPROVED. Both findings traced to the exact decoder-table
  entries that justify them (Push_r16 => -2, Retnd_imm16 => 4 + imm16), unsigned_abs() correct at
  all four call sites, no push/pop/call/ret Code variant can reach the zero-refusal path, and the
  32-bit walkthrough of push eax / pop ecx / call / ret 8 checks out.
  It also confirmed independently what I had already recorded: movsxd_widens and
  a_call_goes_where do not test this fix.
  One Minor worth acting on, and a good one: the `push imm` path was correct ONLY by coincidence.
  read_operand sizes an immediate from the OTHER operand, and push has none, so it answered with
  the pointer width — making the emitted op "IntSExt eight bytes into two" for a 16-bit-operand
  push. A narrowing spelled as a widening. The interpreter cancels it (sign_extend is identity at
  eight bytes, then the mask truncates — remu64 does the same), so nothing observable was wrong.
  Ruling (commit b280688): fixed anyway. Reason: A3 READS these ops rather than executing them,
  and an SSA pass handed IntSExt(8 -> 2) has been told something false about the program. The
  decoder already sign-extends the immediate to its encoding's implied width, so the right answer
  needs no operation at all — a constant carrying the slot's width. read_operand is now bypassed
  for that case deliberately, and register/memory forms refuse on a width mismatch instead of
  shifting bytes silently.
  Honest limit, recorded because it matters: no test can distinguish the two versions. The only
  form where the widths differ needs a 0x66 prefix, which iced's CodeAssembler cannot emit
  through the oracle's closure API. The new test (an_immediate_push_fills_the_whole_slot) passes
  on both. It is kept because nothing covered immediate push at all, and it does pin
  sign-extension of negatives through a push/pop pair — the oracle compares registers, not
  memory, so a lone push would only have shown the pointer move.
  Deferred to A2b: a raw-bytes oracle path, so forms the assembler cannot express (0x66-prefixed
  push among them) become testable at all.

Task 10: complete (commits 1f007b3, 6695db3, c7e3437, b280688; re-review clean; one fix round).
  Tests 123 passing, 0 failing. Clippy, fmt and the workspace suite all green.

Task 11: implementer reported DONE, commit 4d3672d, no divergence on the first run — the sixteen
  predicates were already right, which matches what Task 10's reviewer found by auditing them one
  by one. So control.rs was not touched; the task is tests only, as intended.
  Report numbers wrong again (ninth or tenth time this stage): it said 123 workspace tests. The
  suite says 124. oracle_mode64 36 confirmed by me. I no longer treat any reported count as data.
  I then proved the new gate can fail rather than trusting that it passed. Changed `jl` from
  IntNotEqual(SF, OF) to IntEqual(SF, OF) and ran it:
    jl 0x0,0x0: Diverged { what: "rip после условного перехода", emulated: 65561, lifted: 65562 }
  It named the condition and the operand pair. Restored, re-ran, 36 green. That is the second
  independent property this test has now demonstrated — the first being the both-outcomes
  assertion, which is present at oracle_mode64.rs:492 and passes, so the six pairs really do
  produce both a taken and a not-taken branch for every condition.
  Review dispatched (b280688..4d3672d).

Task 11 review: APPROVED. The reviewer did not take the harness on trust — it read iced's
  code_asm to establish that `mov r64, imm64` always encodes as exactly one instruction for every
  one of the six immediates (so the four-instruction cap never misaligns the two executors), read
  remu64's engine to confirm the count check fires BEFORE the fifth instruction with RIP left at
  the reached address, and read the interpreter to confirm clear_branch/CBranch cannot let a mov
  or cmp set the branch spuriously. It also verified the fmt reflow was token-identical rather
  than believing the report.
  Only defect found in the code was in the report's own numbers, again.
  One real fragility, worth acting on: it computed the full truth table and found `je` takes its
  branch on exactly ONE of the six pairs, and `jo` overflows on exactly one. A margin of one pair
  means the coverage guard rests on a single value — a bug need only spare that value.
  Ruling (commit 57b7f96): two pairs added (a second equality, a second overflow) and the
  assertion strengthened from "at least one of each" to "at least two of each". Two is not a
  round number: it is the point below which the assertion stops saying anything about the set.
  Verified by execution that all sixteen conditions clear it, not by my arithmetic.
  Ruling (same commit): the condition list goes from six to all SIXTEEN. Reason: their
  correctness rested on reading the code against the architecture, and reading establishes what
  is written, not what executes — the same gap that hid three defects earlier in this stage. Ten
  lines convert an audit into agreement with hardware through an emulator checked against it.
  This is exactly the material A3 folds back into readable comparisons, so proving beats
  believing. Cost if wrong: about 128 extra oracle runs, which take under half a second.

Task 11: complete (commits 4d3672d, 57b7f96; review clean; one strengthening round).
  Tests 124 passing, 0 failing. Clippy and fmt green.

Task 12 review: NEEDS FIXES, and it earned that verdict on one finding I should have caught
  myself. The reviewer verified the mask is applied to the sixteen registers and to RIP and NOT
  to the flags, then did what I had not: it worked out which bits survive to the comparison.
  CRITICAL, and mine: `there_is_no_upper_half_to_zero_in_32_bit_mode` could not fail. It called
  the oracle, and the oracle masks by mode width — discarding exactly bits 32..63, the only place
  where "the lifter wrongly zeroed a half that does not exist" could show. Both outcomes gave the
  same masked answer. The mask is my own amendment (4580e56) and this is the interaction I did
  not see when I made it. Fifth "gate that cannot fail" in this project and the first I authored.
  Ruling (commit d74c664): the mask stays — what lives in a half the mode does not define is each
  implementation's business, and demanding agreement there tunes us to remu64's internals. But
  OUR rule is defined, so the test now asks our own machine and reads the whole varnode. It runs
  the same two bytes (8b c1) in both modes and asserts opposite outcomes, so it fails from either
  direction. Proved both: made the zero-extend guard fire in 32-bit (32-bit arm failed), then
  disabled it entirely (64-bit arm failed).
  Second finding, also real: the doc comment claimed the census kept the mnemonic list honest
  while the census tested 21 of about 40 names. Expanded to 40 at 64-bit and 39 at 32-bit —
  every name in the list, both modes, all sixteen conditional jumps — and the comment now states
  what is checked and what is deliberately excluded (nop, which owes zero operations).
  Third finding dismissed with evidence rather than argument: EIP-relative addressing is
  unreachable in 32-bit mode. iced sets that base only under is64b_mode (decoder.rs:2126, 2490);
  a 32-bit encoding with no base is a plain displacement. No 32-bit form exists to test.
  Minor accepted: the push/pop pair cannot detect the stack step (a wrong-but-consistent step
  cancels across a symmetric pair); the single push above it is what catches it. Comment fixed.

Task 12: complete (commits ab940fa, d74c664; one fix round). 133 passing, 0 failing.

Deferred items from A2's final wave, both now cleared:
  Commit 3c8d74a — the ALL opcode list's promise made true. The comment claimed a forgotten
  opcode breaks compilation; a const array promises nothing of the kind. `index_in_all` is now an
  exhaustive match with no wildcard, verified by adding a probe variant: error[E0004] naming it.
  OPCODE_COUNT plus a length check is the second touchpoint, for the case where someone numbers a
  variant without listing it.
  Commit cbfad58 — `vectre vir <path> <addr>`, plus Display for Varnode and Op in vect-ir (no
  register names: the crate does not know x86 exists) and X86Lifter::lift_bytes (so the CLI does
  not become a third place that knows about x86).

MEASUREMENT worth carrying into A2b, taken with that command against 120 entry blocks of a real
  notepad.exe: 1094 instructions, 83 refusals — 92% lifted. The refusals are almost entirely SSE:
  movdqa 48, xorps 11, movups 7, movdqu 6, movsd 2, against ONE sbb, two xadd, two cpuid, four
  int3. The A2b list in the plan assumes adc/sbb/mul/div/setcc/cmovcc are the gap. On this
  evidence they are not — vector moves are, because prologues use them to save registers. A2b
  should be re-prioritised before it is planned, and the number, not a guess, should decide it.

FINAL WHOLE-BRANCH REVIEW: NOT READY. Three confirmed divergences from hardware, all found by
  execution. Its method is worth recording: it built its own copy of the oracle in a scratch
  directory with ONE addition — a memory comparison — and that single change found the first bug.
  C1 `push rsp` stored the already-decremented pointer. The manual is explicit that the value
    pushed is the one the pointer held before the instruction. Reproduced before fixing:
    Diverged { "память по 0x207f8", emulated 0, lifted 248 } — emulator 0x20800, us 0x207f8.
  C2 jmp rax / jmp [rax] / call rax / call [rax] all transferred to address ZERO, because
    near_branch_target answers zero for any operand that is not a near branch. call rax was the
    worst: its stack adjustment was correct, so the fabricated destination looked healthy.
  C3 a segment override was silently dropped — gs:[0x30] lifted as a load from linear 0x30.
  I5 the harness had never compared memory, so everything whose only trace was a store went
    unchecked; a_call_pushes_the_return_address claimed in its own comment to check what landed
    on the stack and could not.

Ruling (commit 6b19fa0): all three fixed plus the memory comparison, and one more found by me
  while measuring the fixes against a real binary — cmovcc and setcc carry a condition code and
  do not branch, so selecting conditional jumps by condition code swept them in. `cmovs eax, ecx`
  lifted to CBranch 0x0: a data move turned into a branch with an invented target. Selection is
  now by flow_control. Six such instructions in 1094.
  The push snapshot is unconditional rather than case-analysed: case analysis in that file has
  already been wrong once, and one extra operation closes the class.
  Far transfers are told from near indirect ones by the TARGET'S WIDTH, not the operand kind —
  the kinds are identical. Re-review confirmed this is exact at both widths by reading iced's
  memory-size tables: near 2/4/8, far 4/6/10.

Measured over 120 entry blocks of notepad.exe, 1094 instructions, before and after:
  refusals 83 -> 89, fabricated zero targets 6 -> 0, honest indirect transfers 0 -> 49.
  Coverage reads 91.9% instead of 92.4%. The smaller number is the more honest one, and that is
  the whole point of the wave.

Re-review of 6b19fa0: APPROVED. It verified each fix against iced's own source rather than the
  commit message — segment_prefix returns None unless an explicit prefix byte is present, so the
  implicit-SS case cannot spuriously refuse; Cmovcc/Setcc/CMPccXADD are in condition_code's list
  but not ConditionalBranch's; both sides of the memory comparison start zero-filled from fresh
  state, so no false divergence is possible.
  It found one more of the same class, correctly labelling it pre-existing and out of that wave's
  scope: loope/loopne reach the conditional-branch arm, and since they carry REAL condition codes
  they pass the predicate builder without complaint — producing a flawless-looking branch that
  has lost the RCX decrement and half the condition.
  Ruling (commit b9c8fa2): fixed anyway rather than deferred. Reason: it is the same defect the
  wave exists to remove, and three lines now beats finding it through A3's output later. The loop
  family is named explicitly, because what distinguishes it is not a property but its membership.

A2 COMPLETE. 139 tests passing, 0 failing. Clippy and fmt clean. 43 commits on stage-a2.
