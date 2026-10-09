# VERIFY-1 probes

Re-check of the `feeback_data.md` items that had no fresh reproduction.
Report and verdicts: [2026-10-09-verify-1.md](../../../docs/superpowers/plans/2026-10-09-verify-1.md).

Read-only: the images are only read by VectRE (or pefile/Capstone); the
emitted C is compiled with `-fsyntax-only` / `cl /Zs` and never linked
or run; the semantic matrix reuses `../c-quality-20261008/witness.py`
(Unicorn). No product code; nothing here is a gate.

Inputs come from the environment, no binaries are committed:

| Variable | Meaning |
|---|---|
| `VERIFY1_BIN` | directory with a fresh release `vectre.exe` / `vectre-mcp.exe` |
| `VERIFY1_IMAGES` | `population.py`: `';'`-separated `<image>\|<32 or 64>` |
| `TMP`, `TEMP` | must point at D: on the owner's machine (C: is full) |

Owner's samples (SHA-256 in the report): `reborn_base.dll` / `lu4.dll`
(`D:\GitHub\VsProjects\NxT-Bundle\...`, PDB beside), clmods
`D:\Dll_DUMP\AdenLand\L2.bin_dump_09-09-2026_12_42_44\clmods_dump.dll`,
corpus `corpus/build/*.exe`.

```powershell
$env:TMP='D:\GitHub\Rust_Projects\VectRE\target\tmp'; $env:TEMP=$env:TMP
$env:CARGO_TARGET_DIR='D:/GitHub/Rust_Projects/VectRE/target/verify1'
$env:CARGO_PROFILE_RELEASE_DEBUG='0'
cargo build --release -p vect-cli -p vect-mcp --bins
$env:VERIFY1_BIN="$env:CARGO_TARGET_DIR/release"

# whole-image printed C census (owned loopback host, stopped at the end)
$env:VERIFY1_IMAGES='<reborn_base.dll>|32;<lu4.dll>|64'
python -I tools/probes/verify-1/population.py D:/tmp/verify1/pop
python -I tools/probes/verify-1/classify.py D:/tmp/verify1/pop reborn_base <reborn_base.dll> 32
python -I tools/probes/verify-1/classify.py D:/tmp/verify1/pop lu4 <lu4.dll> 64
python -I tools/probes/verify-1/aggregate.py D:/tmp/verify1/pop            # sums per image
python -I tools/probes/verify-1/minimal_red.py D:/tmp/verify1/pop lu4 64   # smallest done RED per class
# corpus: the same with VERIFY1_IMAGES = every corpus/build/*.exe (x86 -> 32)

# chosen addresses, MCP + optional CLI parity (C-06, clmods VP-001..023)
python -I tools/probes/verify-1/addresses.py <out> <image> 10002770,100070C0 --tools decompile,signature,frame --cli --bits 32
cmd /c tools\probes\verify-1\msvc_c11.cmd x86 <out>\10002770.c <out>\100070C0.c
python -I tools/probes/verify-1/disasm_bytes.py <image> 32 100070C0 1000713E

# pack/unpack lift forms: copy pack_forms_probe.rs to
# crates/vect-lift/tests/verify1_pack_forms.rs, run, delete the copy
cargo test -p vect-lift --test verify1_pack_forms -- --nocapture

# CRT/guard names: gate evidence vs folded names
$env:VECTRE_IDA_PARITY_EVIDENCE='D:/tmp/verify1/ida-evidence'
cargo test -p vect-ui --lib ida_names_gate
python -I tools/probes/verify-1/functions_dump.py corpus/build/traps-x64-Od.exe <functions.json>
python -I tools/probes/verify-1/ida_sites.py D:/tmp/verify1/ida-evidence traps-x64-Od 140001D20,140001D75,140002308,140002A77
python -I tools/probes/verify-1/ida_named_vs_sub.py D:/tmp/verify1/ida-evidence/traps-x64-Od-with-pdb.json <functions.json>

# semantic matrix (C-01 reference): as ../c-quality-20261008/README.md, then
python -I tools/probes/verify-1/witness_warnings.py <witness root> [<earlier witness-results.json>]
```

`classify.py` notes: Clang skips its uninitialized analysis in a function
that has errors, so the flow profile drops `-Wimplicit-function-declaration`
and declares undeclared frame slots `s<N>` at file scope — a harness device,
not evidence of a correct declaration. Classes are heuristics over the C text
plus `vectre high` register origins; the report states their limits.
