# First-boundary semantic witnesses

Read [the handoff and limits](../../../docs/handoff/2026-10-08-c-quality-closure.md).
Requires Python pefile/unicorn, Clang/lld-link, prepared MSVC corpus and the owner's
exact reborn/lu4 images, matching PDBs and hde64 header. Compiles generated C and
emulates it; never loads target code natively.

**Inputs on another machine (INT-1).** The paths below are the owner's machine.
The runners read the inputs from environment variables and fall back to those
paths: `VECTRE_PROBE_X64` (lu4.dll), `VECTRE_PROBE_X86` (reborn_base.dll),
`VECTRE_PROBE_HDE64_H` (xhook `hde64.h`, `pstdint.h` beside it). The images,
PDBs and header are not in the repository. `--previous` names an earlier capture
of `../gui-pipeline-20261008` (the owner keeps one under the Git-ignored
`openspec/`); without one, run that capture first into a directory of your own.
Nothing in the repository's gates depends on these runners or on `openspec/`.

```powershell
cd <repo root>
$env:VECTRE_C_QUALITY_ARTIFACTS = '<vectre-checkout>\target\c-quality-repeat'
$env:TEMP = "$env:VECTRE_C_QUALITY_ARTIFACTS\tmp"
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
cargo test -p vect-decomp --lib --test c_environment_test --test c_layout_test --test c_quality_pipeline_test
cargo test -p vect-decomp --test signature_width_test
cargo test -p vect-analysis --test zero_identity_test
cargo test -p vect-types --test pdb_tpi_test
cargo test -p vect-print --test types_print_test
cargo build -p vect-db --example quality_probe
cargo build -p vect-db --example quality_ir_probe
```

Capture real stages using `target/debug/examples/quality_probe.exe <full image path>
<hex VA> <full output directory>`:

| Image | VA | Subdirectory under the artifact root |
|---|---|---|
| lu4.dll x64 | 180009FC0 | fresh-append-x64 |
| reborn_base.dll x86 | 10007400 | fresh-append-x86 |
| lu4.dll x64 | 18000A670 | fresh-peb-x64 |
| reborn_base.dll x86 | 1000A890 | fresh-peb-x86 |
| lu4.dll x64 | 180022BF0 | fresh-hde-x64 |
| corpus/build/structs-x86-Od.exe | 401170 | fresh-manhattan-32 |
| corpus/build/structs-x64-Od.exe | 1400011F0 | fresh-manhattan-64 |
| corpus/build/structs-x86-Od.exe | 401000 | fresh-chain-32 |
| corpus/build/structs-x64-Od.exe | 140001000 | fresh-chain-64 |

Image locations: [the earlier audit runner](../gui-pipeline-20261008/README.md).
The old `selected-witnesses.json` supplies function identities/physical parameter
locations, never new C. Its input baseline must still match. Then:

```powershell
python tools/probes/c-quality-20261008/witness.py $env:VECTRE_C_QUALITY_ARTIFACTS --previous openspec/changes/nxt-quality-20261008/artifacts/pipeline-gui-20261008
python tools/probes/c-quality-20261008/syntax_probe.py $env:VECTRE_C_QUALITY_ARTIFACTS
```

Run the witness **once, serially**, after all captures finish. Concurrent runs
write the same compiled folders and invalidate evidence. Final expected matrix:
16,646 comparisons; keep warnings distinct from zero observable divergence.
The separate full-snippet syntax runner currently exits1:8/9 raw C files parse,
while hde64_disasm lacks two callee declarations (C-08). It records an additional
declaration-only context check for type/body syntax, never ABI or algorithm proof,
and never turns the raw failure into a PASS.

For each AppendStr/X_GetPeb row, additionally run:
`target/debug/examples/quality_ir_probe.exe <image> <VA> <append|peb> <folder>/real-ir-witness.tsv`.
Each requires 256 successful Low/SSA/High/reference states, not matching errors.

Fresh host parity after source freeze (five real functions × ten stages):

```powershell
$env:CARGO_BUILD_JOBS = '4'
$env:CARGO_PROFILE_RELEASE_DEBUG = '0'
$env:VECTRE_GATES_STRICT = '1'
cargo build -p vect-cli -p vect-mcp --release --bins
python tools/probes/c-quality-20261008/mcp_parity.py "$env:VECTRE_C_QUALITY_ARTIFACTS\mcp-parity" --profile release
```

The parity runner starts/stops only its own hidden loopback child. It preserves
server info, exact CLI/MCP text/structured results, repeats, source/binary and
image/PDB hashes. The old running GUI is a separate build, not fresh evidence.

Outputs: bytes/Low/SSA/High/structure/signature/raw and typed C, IR tables, layout C,
exact compiler inputs/commands/warnings and witness-results.json. Preserve failed
receipts before retry. Source/data equality, refusal and compiler warnings differ.
Changed image/PDB/bindings require a new baseline; old addresses must not be reused.

Strict checks: `cargo xtask check`; gates `structure_gate high_gate out_of_ssa_gate
frame_gate signature_gate oracle3_gate mirror_test gui_mirror_test`. Ratchets only
shrink after review. Old GUI binary results do not certify the new build.
On a disk-constrained host, equivalent direct Cargo gates with jobs4/release
debug0 reduce PDB footprint; do not weaken strict inputs, guards or thresholds.

The original analysis inputs are not distributed. Set the documented environment
variables to authorized paths for that experiment. The `target/private-inputs/`
paths are local placeholders, not fixtures provided by the project.
