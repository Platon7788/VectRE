# Decompiler reliability: strategy and authorised first wave

Owner authorised implementation on 2026-10-11 after the disassembly/C audit.
This extends the open `nxt-quality-20261008` contract; it does not archive it.
The owner explicitly prioritised the first wave over the previous pause/queue.
Later work remains in the existing sequence and CS design, with the refinements
below. On 2026-10-12 the owner separately authorised an isolated remu64 branch
for the reproduced IDIV defect, its regression/validation, and a local merge to
main only after successful checks. This does not authorise unrelated sibling
changes or a remote push.

## Priority and dependencies

1. Permanent counterexamples and honest completion/diagnostic propagation.
2. Exact C expression semantics: Piece, widths, operations, explicit unknowns.
3. Coherent byte storage for overlapping/addressable frame accesses.
4. Physical return channels and floating return bit reinterpretation.
5. Function summaries (existing CS), oracle validation before consumer enablement.
6. Reaching memory definitions across CFG and call argument recovery.
7. Logical multi-range functions, jump tables, exceptional control flow.
8. Instruction coverage ranked by measured function refusals.
9. Variables, prototype constraints and types with evidence/conflicts.
10. Semantics-preserving structuring and simplification.
11. C-SPAN provenance/status, navigation and remaining boundary fixes.

First-wave predecessor argument recovery is a bounded precursor to steps 5/6,
not a claim to solve general MemorySSA or interprocedural aliasing.

## First-wave contract

- Preserve seven audit witnesses: same-offset and shifted byte overlap, composed
  dividend, predecessor fifth argument, SSE conversion, CPUID, floating return.
- Compare original machine execution and compiled generated C at O0/O2 wherever
  semantics are implemented. Compare physical result channels and memory effects.
- Unknown intrinsics retain identity/inputs and explicit diagnostics; never emit
  an unexplained zero. Partial is an interim boundary, not functional coverage.
- Piece retains both halves. C arithmetic respects machine widths and unsigned
  promotion, and unsupported widths are diagnosed rather than silently truncated.
- Overlapping frame accesses share backing storage and preserve access widths.
- Floating return reinterprets machine bits, rather than numerically converting
  the bit pattern or returning through the integer ABI channel.
- Stack arguments may cross predecessor blocks only with a conservative proof;
  conflict, call interference, alias ambiguity and budgets remain explicit.
- Incomplete required dependencies propagate to High/C, without L1->L2 reads.

## Acceptance and evidence

Regression controls must fail on the old counterexamples. Permanent tests live
in tracked files, not ignored scratch. Independent compiled-C witnesses must
retain compiler/emulator identities and distinguish failures, skips and unknowns.
Run relevant crate tests/gates, fmt/size/hash checks, both strict clippy variants
and public/private docs. Do not weaken old gate expectations to hide failures.
Measure time/memory where affected; preserve deterministic visible output and
bounded hostile-input behaviour. All temp/build output stays on D:/E:.

## Emulator follow-up

The sibling is an execution oracle, so its required scope differs from C
reconstruction. First fix the reproduced IDIV host panic and preserve the
emulated divide-error outcome. Then build independent/native witnesses for
division boundaries (zero divisor, quotient overflow, signed minimum/-1,
ordinary high-word dividends) on both architectures, checking registers and
memory at faults as well as successful results. Continue with measured gaps in
flags, partial registers, conversion boundaries, floating special values and
SIMD lane behaviour. Existing tests for an operation are evidence of a covered
slice, not proof of complete ISA coverage. Use this matrix to decide which
VectRE equivalence gates need a second oracle before enabling new semantics.

## Existing CS refinement

The existing CS design is the single summary architecture. Validate summaries
before CS-3 consumer enablement (the old CS-5 table ordering must not override
the design's mandatory validation risk condition). Bootstrap conservatively to
avoid summary/SSA circular reasoning. Distinguish may-write from must-write and
register effects from pointer memory effects; incomplete analysis cannot prove
preservation. Future stages need their own tested acceptance scope.

## Results

The authorised first wave is implemented and its final validation passed.
The final evidence table below supersedes intermediate pending/failure records.
No percentage or universal correctness claim is implied; the change stays open.

The final focused debug run passed 46 tests: out-of-SSA regressions (16), frame
parameters (4), operation boundaries (19), nested projections (2) and x86
storage projections (5). It covers structured return/condition expression IDs,
effectful high operands, immutable input High/structure, and Copy3 boundaries.
The unsigned high-product proof accepts only direct zero-extended 32-bit factors
and exact offset-four/result-four extraction. It no longer guesses a dominating
definition from `last_src`; signed, general-wide and other-offset cases refuse.
Release execution and the broader final checks remain pending at this point.

On this frozen VectRE source, `xtask check fmt clippy clippy-shipped` passed
(3.7/31.3/9.1 seconds), and strict public/private workspace documentation passed
(35.9/37.3 seconds). These checks precede the authorised sibling merge; the
consumer execution gates will record their actual remu64 commit separately.

Permanent witnesses: `crates/vect-db/tests/c_reliability_gate/main.rs` and
`operations.rs`, registered in xtask GATES. The first run after fixing the
COFF/runtime harness passed all 13 gate tests in debug: original machine code
versus compiled C at /Od and /O2, byte overlaps/snapshots, full dividend,
real callee argument closure, physical XMM0 return bits, independent arithmetic
over widths 1/2/4/8 and an intentionally incorrect dividend control.

The real memcpy runtime is compiled and executed, not substituted by a fake
result. Its x86 /O2 COFF contains both an actual definition and an undefined
same-name symbol; the loader now resolves to the actual compiled definition and
rejects conflicting definitions. x86/x64, both optimizations and lengths
0/1/7/31/64 preserve source/destination surroundings and return the destination.

Fast regressions cover dependency exclusion/re-inclusion, shared argument
search budget, conflicting/missing/aliased writes, per-byte definite assignment,
parameter known widths and preserving snapshots. The x86 printer projects only
architectural GPR storage to 32 bits; a real wide arithmetic temporary must not
lose its high half.

Final review added conservative boundaries for dynamic/computed SubPiece
offsets, out-of-source extraction and noncanonical integer widths. An absorbing
identity cannot hide them. Floating low-lane projection checks structured
conditions as well as High statements. Unsigned comparisons retain their
opcode semantics with signed hints. The proven x86 low product of two extended
32-bit operands uses unsigned multiplication modulo 2^32; other wide cases
remain partial. Shared frame/float helper definitions are guarded when several
emitted functions are compiled together.

The Lua switch regression separately checks the unchanged structure-kernel
expectations and the query's new dependency contract: done is the conjunction
of kernel/input completeness, and diagnostics are exactly their union. It does
not declare an incomplete dependency complete. After this change and the x86
low-product fix, all 35 decomp-query tests, 12 operation-boundary tests and the
dependency exclusion regression passed. Arithmetic witnesses are compiled in
groups of five functions within the existing COFF mapping budget; the loader's
address-space guard was not relaxed.

Remaining boundaries: CPUID/SSE conversion intrinsics and general values wider
than 64 bits are explicit provider/Refusal results, not implemented execution.
Float parameter ABI, general x86 wide intermediates, divide-exception equivalence,
general memory reaching definitions/aliasing, exceptional CFG and logical
multi-range functions remain future stages. Byte backing describes connected
observed ranges, not the full native stack geometry or unknown callee extents.
Differential witnesses cover chosen inputs and ordinary return/memory behaviour;
they do not prove universal equivalence or whole-program concurrency semantics.
Original and compiled machine code use the same remu64 execution engine in this
gate. Independent integer expectations and sabotage controls reduce that blind
spot, but do not replace a second execution oracle for all machine semantics.
Native/independent-emulator fault and instruction witnesses remain necessary
before a broader equivalence claim.

The separate IDIV correction is scoped to host-panic prevention and unchanged
data registers/flags on the error path. Independent review also found that the
engine advances RIP before instruction execution and does not restore it on
generic errors. Therefore a divide-error Result is not a claim of precise x86
fault delivery or unchanged whole architectural state. Fault-IP policy needs
its own cross-instruction design and independent witnesses.

External emulator baseline at the initial read-only inspection: remu64 HEAD
`99ff51efa9f9f02e55bcdc7eab213ca3d57dfe3b`; tracked files were unchanged (pre-existing
untracked feedback/list files). Read-only inspection found that byte memory,
CPUID outputs, MOVSD lane behaviour and CVTSI2SD/CVTTSD2SI have implementations
and dedicated tests; those suites were inspected, not rerun. C reconstruction,
frame variable aliasing and C return typing are VectRE responsibilities.

An isolated execution probe confirmed a separate emulator defect:
`IDIV RCX` (`48 F7 F9`), `RDX=0x8000000000000000`, `RAX=0`,
`RCX=0xFFFFFFFFFFFFFFFF` causes a Rust panic at
`remu64/src/engine/instructions/arithmetic.rs:412` (`i128::MIN / -1`),
before the existing quotient range check. It should report the existing
divide-error outcome instead of unwinding. The probe caught the panic; its
zero process exit is not an emulator success. Source and execution evidence:
`<scratch>/vectre-audit-20261011/remu-idiv-probe/src/main.rs`.
No sibling source was changed during that initial inspection. The recommended separate correction was:
checked division before remainder calculation, plus the above r64 regression
and ordinary divide/overflow controls. Emulator-dependent gates alone cannot
establish exception equivalence while this defect remains.

The owner-authorised sibling follow-up is now implemented and locally merged
to `remu64/main`, commit `15a016bc75ffb8adbb4c92408d262299e892e1f0`, from
`fix/idiv-signed-overflow-20261012`. Checked division exits before remainder
calculation and register writes on the paired-minimum/-1 overflow. Independent
review approved the final source and nine-file scope. Final-source validation:
1878 tests passed (two existing ignored separately), 290 xtask guards passed,
both strict clippy variants and fmt passed; all four unchanged benchmark bands
passed with engine digest `1fc7df6d151527fa`. Census was retaken officially and
floors raised to 126 binaries/1148 encodings; no ceilings/exclusions were relaxed.
Strict rustdoc still fails with the exact baseline diagnostics (13 public,
38 private), independently verified byte-identical on the final source. No
new docs diagnostics or unrelated docs corrections are included. Main is
tracked-clean and the two pre-existing untracked files remain; no push occurred.
The permanent sibling report is
`../remu64/docs/superpowers/plans/2026-10-12-idiv-overflow.md`. VectRE consumer
gates against this merged HEAD passed: `oracle_mode64` 84/84 (29.9 seconds)
and `oracle_mode32` 34/34 (22.9 seconds), no ignored or failed tests.

The first full High gate exposed eager evaluation of reconstructed call
arguments in `high_eval`, even when their values were discarded. Unresolved
arguments now reveal this as UndefinedValue rather than silently receiving zero.
The interpreter correction evaluates the machine call target in every mode,
reads physical inputs for a CalleeReads trace, and evaluates reconstructed
annotations only when an annotation-based trace requests them. Unknown values
still refuse that last mode. Two permanent controls cover ordinary SSA agreement,
both trace modes and an undefined indirect target. No gate exclusions or named
leftovers were added. The failed initial run remains part of this evidence;
The next full run also exposed a synthetic physical-argument assignment emitted
from an unresolved annotation before the call. `emit_call` now emits this
assignment only for a resolved argument, retaining the unknown annotation and
its diagnostic. The dedicated regression covers physical inputs, ordinary and
annotated trace modes. With both corrections the full release `high_gate`
passed on the corpus (384.30 seconds); no exclusions were introduced.

Compiler identity for this verification (vcvarsall default, verified via
`where cl`): MSVC tools `14.51.36231`, compiler `19.51.36260`, Hostx64.
SHA256 of x64 `cl.exe`:
`B0A1818EBAE6DA7F18230A84E76CE839212584AC4C2AB55B97A0D5268085DA57`;
SHA256 of x86 `cl.exe`:
`58702ED8002B28348DBBD1099E9D2C2B2B092681CDA024A5EAEE371CC28AA881`.
The compiled witnesses use /Od and /O2 with the harness's real COFF loader.
The x86 low-product control constructs High explicitly and tests the emitter
against independent wrapping arithmetic; it is not an original-IMUL pipeline
differential witness. Corpus regressions separately cover pipeline consumers.

The first combined-helper fixture also exposed an existing integration boundary:
inferred anonymous type names (`T_0`) belong to a per-function TypeStore and can
collide when independently typed outputs are concatenated. The helper-closure
witness therefore uses the actual public untyped emitter, retaining the full
query-completeness assertion and original machine-code comparisons. Typed
single-function witnesses remain enabled. Shared type identity/names for a
whole translation unit require a separate design; this wave does not claim
that arbitrary independently typed functions can be concatenated safely.
The existing x86 `c_preamble` also defines the global `__vect_umulh` helper
without a translation-unit guard. The combined-helper witness covers the
frame/float helpers, not arbitrary repeated high-product preambles. Shared
helper/type identity for concatenated outputs remains a documented boundary.

Addressable byte backing makes MSVC /GS insert security-cookie imports. The
freestanding COFF witness explicitly uses /GS- because it has no Windows CRT
startup/security-cookie runtime; generated product C does not acquire a /GS-
policy. A permanent compiler contract executes a local address-taken array on
x86/x64 at both optimizations and verifies closed symbol resolution and output.

The old constructor oracle compares EAX and DATA, not the full x86 return ABI.
The signature builder deliberately marks a changed EDX as a hypothetical
eight-byte return: this is not proof that the function returns EDX:EAX. The
printer's new ABI guard correctly reports that unsupported full return as
partial. A scoped EAX witness may only proceed when every required dependency
is complete and rerendering the same function with an explicitly four-byte
return removes every printer diagnostic. It must retain the original partial
query, run the same original/compiled comparisons and reject any remaining
unsupported intermediate. This corrects the previous false full-ABI claim;
it does not establish or implement general x86 eight-byte return semantics.

Latest completed first-wave release witness run: all 22 tests passed, including the real
x86 AL/AH pipeline at /Od and /O2. `c_honesty_gate` passed; the full High and
out-of-SSA corpus gates passed. The bounded structural projection now traverses
equal-width wrappers before GPR normalization, including four-byte Store values.
Negative controls retain effectful high operands and evaluate the retained low
operand once. All temporary projection instrumentation has been removed.

The earlier `count_down@loops-x86-O1.exe` refusal exposed an eight-byte Piece
dividend stored in a Scratch variable. A bounded same-block proof now projects
unsigned division/remainder only when its upper dividend is zero and its
divisor fits 32 bits. Unique earlier definitions, widths and operand availability
must be proven; calls, Phi, conflicting/forward/cross-block definitions and
effectful upper operands refuse. Snapshot loads retain their original variables.
Sixteen positive/negative cases for each operation and compiled /Od-/O2
division/remainder witnesses passed. This is not divide-fault equivalence.
The projection shares a 65,536-visit primary meter and depth limit 128;
individual purity proofs have their own 4096-node bounds. The primary meter
is not a claim that all supporting proof work totals only 65,536 operations.

An earlier broader `oracle3_gate` run passed 32 tests, failed two and ignored
its existing one measurement. The count_down x86 /O2 issues led to nested-slice
and strict unsigned high-product corrections. The next run on merged remu64
passed 30, failed four and kept that one ignored measurement: the stricter upper
word matcher still refused the exact high word of SExt8(src4) in collatz, and
the new whole-arena projection hit orphan temporary VarIds in two x86 trap
fixtures. These are being corrected with exact sign-word and unreachable-arena
controls; the gate is not yet passed. The companion full fast run was stopped
during compilation to freeze source for this repair and is not claimed as a
pass. Named leftovers and exclusions were not expanded.
General wide storage/ABI still needs a real compiler-runtime closure;
fake replacements for MSVC int64 helpers cannot establish their machine ABI.

The final corrective constructor census passed, including count_down x86 O1/O2
and collatz. Exact upper-word emission now shares one classifier with diagnostics
and liveness: unsigned 32-by-32 product, or the high word of SExt8(source4).
Snapshot recovery additionally requires a globally unique earlier definition in
the same call-free block, no Phi, pure original expression, and operand
availability at its definition. Earlier saved Load values remain variables;
direct loads and mutable, forward, cross-block or unresolved definitions refuse.
Only the specific Assign/Store use is rewritten, not every use of a shared
expression. New compiled /Od-/O2 witnesses check independent product/sign
arithmetic, memory overwrite after the snapshot, and exactly one observed load.
Their full release execution is still pending.

The attempted nested-first order regressed the already proven O1 division:
normalization removed the SubPiece pattern before the local proof could see it.
Independent source review alone missed this coverage interaction; the actual
constructor census caught it. Final order is local proof, nested slices, local
proof again, sharing the same 65,536-step meter without resetting it. The second
pass rebuilds evidence after the first rewrites. The corrected census passed;
no named leftovers or exclusion lists were expanded. The orphan-arena regression
also passed using the real compactor and a valid EAX return fixture.
Final broad gates and fast tests are in progress, not claimed as passed.

The broader oracle3 gate subsequently passed all 34 tests (one existing ignored
measurement remains separate), including both formerly panicking x86 trap
fixtures and the original/compiled constructor matrix. The expanded C gate
passed 27 tests; its remaining failure was a positive textual assertion that
mistook the unused unknown-return declaration for a call in the generated body.
That assertion is now scoped to the function body, retaining all negative
Refusal controls. A final rerun is required. The hostile run was stopped during
compilation, so its printed cancellation failure is not a semantic gate result.

The full fast run then found an actual x86 FS/GS scalar regression: the new
wide-intermediate guard sees an eight-byte virtual segment-base slot although
the lifter explicitly consumes its four-byte slice for native address arithmetic
(`vect-lift/src/x86/operand.rs`). Printed C already declares the local as
uint32_t; its High hint still remains eight-byte. The correction must prove
native low-byte consumers on exact immutable FS/GS entry variables, preserving
the uint64_t helper ABI and x64 behavior. The existing four pipeline cases must
pass without weakening their completeness assertion. This repair is in progress.

External oracle concern: remu64 currently masks the effective offset before
adding its u64 segment base, with no subsequent Mode32 mask in that path. This
differs from the lifter's native-width base/add expression for poisoned upper
base bits or wrap. The new poisoned-provider/wrap witness therefore needs an
independent expected result for the explicit VIR contract; it cannot use that
remu path as an independent witness of those cases. A hardware-backed resolution
of the discrepancy is separate from the already completed IDIV correction.

The FS/GS repair passed all 59 focused C-consumer tests: environment (3), byte
backing (5), frame parameters (4), operation boundaries (19), printing (16),
stack addresses (4), nested projections (3), and x86 storage projections (5).
It preserves the four existing architecture/segment pipeline cases and adds
eight rejected entry/mutation/Phi/wide cases. Independent review found and
closed a shared-expression hole: a read could have an allowed low parent and
also be a bare Structured condition or High terminator. Eleven additional
contexts now reject that combination. All expression-bearing Structured roots
and High Branch/JumpInd roots are inspected within the shared meter; original
High/Structured inputs remain unchanged. The compiled poisoned-provider/wrap
witness is still pending the final release C gate.

The old positive Piece printing fixture had a one-byte high parameter and
four-byte low constant but declared an eight-byte result. The stricter width
guard correctly rejects this malformed operation. The fixture now explicitly
extends its high operand to four bytes and uses an eight-byte return contract,
preserving its shift/or expectations and adding a clean-diagnostics assertion.
Negative tests for mismatched Piece widths are unchanged.

Final expanded release C gate: **29/29 passed**, no ignored tests. This includes
the new snapshot evidence controls and /Od-/O2 runtime witnesses, sign-word and
high-product arithmetic, and FS/GS poisoned uint64_t providers/native wrap with
both observed counters exactly one. Runtime was 78.87 seconds; including the
release build, xtask reported 342.7 seconds. Evidence:
`<scratch>/vectre-audit-20261011/final-c-reliability-native-roots.log`.
This is the final native-environment/root-guard source; earlier 27/1 results
above remain historical failures, not current gate status. The final full fast,
oracle3/hostile, fmt/lint and public/private documentation checks are pending.

Final core release checks subsequently passed: oracle3 **34/34**, plus its one
existing ignored measurement (288.89 seconds runtime), and hostile **1/1**
(379.90 seconds runtime). Including builds, xtask reported 662.0/385.1 seconds.
The disk guard initially refused while debug was building above the 40 GB cap;
after that profile released its build lock the standard idle-cache cleanup
allowed the retry. The cap was not changed. Evidence:
`<scratch>/vectre-audit-20261011/final-native-oracle-hostile-retry.log`.

Both strict clippy variants and public/private workspace docs passed on this
final core (208.3/70.6/54.6/56.4 seconds). Fmt only found the new Piece test
fixture's wrapping and was corrected with crate-scoped rustfmt. A later fast
failure was another old test expectation: an inferred eight-byte x86 contract
was expected to have no Refusal. It now requires the honest partial boundary
and verifies clean emission after explicitly selecting native four-byte return
and argument contracts. This is a stricter completeness test, not added wide
ABI support. All **76 tests across 12 C-consumer targets passed** afterward.
The affected fmt/all-target clippy recheck passed (7.1/17.7 seconds).
Evidence: `<scratch>/vectre-audit-20261011/final-test-contract-strict.log`.
At that intermediate checkpoint the final full fast run was pending;
the shipped/doc source has not changed since their successful strict run.

## Final first-wave validation (2026-10-12)

The final full fast workspace run passed: **2450 passed, 33 ignored**, across
212 result groups (185 integration targets plus libraries/binaries). There were
zero failed result groups; xtask returned exit 0 and reported 1452.7 seconds.
Ignored measurements/manual-input cases remain ignored, not successful evidence.
Both repository size and hostile-image hash guards passed in this run.
Evidence: `<scratch>/vectre-audit-20261011/final-fast-wide-contract.log`.

| Final check | Result |
| --- | --- |
| Full fast workspace | 2450 passed / 33 ignored / 0 failed |
| Independent compiled-C reliability gate | 29 passed / 0 ignored |
| All C-consumer integration targets | 76 passed across 12 targets |
| oracle3 release | 34 passed / 1 ignored measurement |
| Hostile-input release gate | 1 passed |
| Merged-remu64 consumer oracle_mode64 / oracle_mode32 | 84 / 34 passed |
| Strict clippy all-targets and shipped lib/bins | PASS |
| Strict public and private workspace rustdoc | PASS |
| Crate formatting / size / image-key hash guards / diff check | PASS |

The final test-contract fmt/all-target clippy recheck also passed. Shipped/docs
source did not change after their successful final-core run. Final `git diff
--check` passed after the fast run. At validation time no VectRE commit or remote push was made.
The remu64 main HEAD was independently rechecked as
`15a016bc75ffb8adbb4c92408d262299e892e1f0`.

Acceptance applies to the first-wave contract and tested witnesses. General
x86 wide ABI, full memory/alias reasoning, exceptional control flow and logical
multi-range recovery remain later stages. FS/GS native-VIR witnesses prove the
emitted contract, not resolution of the documented remu64/hardware discrepancy.
The remu64 IDIV fix does not change fault RIP handling; its strict rustdoc
errors are independently verified baseline errors, not a passing docs check.
Typed output concatenation/type-name collisions and repeated helper declarations
still require a translation-unit contract. No completeness percentage is inferred
from these test counts. The open xflow change is not archived.

## Owner-authorised local integration (2026-10-12)

The owner subsequently authorised committing the completed wave and integrating
it into each repository's existing primary branch. VectRE uses `master`; remu64
uses `main` and already contains the verified IDIV commit above. VectRE is
committed on `fix/decompiler-reliability-wave1-20261012` and integrated into
`master` by a local fast-forward after staging/diff validation. Owner-provided
images and unrelated sibling files are excluded. No remote push is included
in this integration. The open xflow change is not archived.
