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
| `TMP`, `TEMP` | writable scratch directory with sufficient free space |

The original private samples are not distributed. Use authorized local inputs
for the exact historical cases; `corpus/build/*.exe` is available for a
public smoke run. Do not reuse the original addresses on another image.

```powershell
$repo = (Get-Location).Path    # start at the checkout root
$scratch = Join-Path $repo 'target/verify1'
$env:TMP = (New-Item -ItemType Directory -Force (Join-Path $repo 'target/tmp')).FullName
$env:TEMP = $env:TMP
$env:CARGO_TARGET_DIR = $scratch
$env:CARGO_PROFILE_RELEASE_DEBUG='0'
cargo build --release -p vect-cli -p vect-mcp --bins
$env:VERIFY1_BIN="$env:CARGO_TARGET_DIR/release"

# whole-image printed C census (owned loopback host, stopped at the end)
$image = Join-Path $repo 'corpus/build/traps-x64-Od.exe'
$env:VERIFY1_IMAGES = "$image|64"
$pop = Join-Path $scratch 'pop'
python -I tools/probes/verify-1/population.py $pop
python -I tools/probes/verify-1/classify.py $pop 'traps-x64-Od' $image 64
python -I tools/probes/verify-1/aggregate.py $pop

# pack/unpack lift forms: copy pack_forms_probe.rs to
# crates/vect-lift/tests/verify1_pack_forms.rs, run, delete the copy
cargo test -p vect-lift --test verify1_pack_forms -- --nocapture

# CRT/guard names: gate evidence vs folded names
$env:VECTRE_IDA_PARITY_EVIDENCE = Join-Path $scratch 'ida-evidence'
cargo test -p vect-ui --lib ida_names_gate
$functions = Join-Path $scratch 'functions.json'
python -I tools/probes/verify-1/functions_dump.py $image $functions
```

`classify.py` notes: Clang skips its uninitialized analysis in a function
that has errors, so the flow profile drops `-Wimplicit-function-declaration`
and declares undeclared frame slots `s<N>` at file scope — a harness device,
not evidence of a correct declaration. Classes are heuristics over the C text
plus `vectre high` register origins; the report states their limits.
