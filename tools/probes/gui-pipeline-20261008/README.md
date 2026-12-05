# Live GUI pipeline probe: 2026-10-08

Read the [audit and acceptance criteria](../../../docs/handoff/2026-10-08-reborn-lu4-pipeline.md)
before interpreting counters. These are audit readers and independent compiler/CPU
controls, not production changes or a whole-program reliability score.

Requirements: Windows, Python with requests/pefile/capstone/unicorn/jsonschema, LLVM clang,
lld-link and llvm-pdbutil on PATH, built `target/release/vectre.exe`, and the
user's GUI MCP at localhost:7392. Both configured DLLs must already be open.
No target DLL/EXE is started or loaded natively. Generated C is compiled and
emulated in Unicorn. HTTP sessions owned by the probe are deleted in `finally`.
Two reader workers maximum; lift and SSA censuses run sequentially.

Use a **fresh, dedicated output directory**. `capture.py` refuses resume if
input/PDB, release, source or HEAD identity changed. Keep the previous receipts.
The specialized helper/layout/chain witnesses include case addresses specific
to the original inputs; do not reuse their addresses or expected source
semantics on other DLLs.

Set `VECTRE_PROBE_X86`, `VECTRE_PROBE_X64` and, for `layout_review.py`,
`VECTRE_PROBE_HDE64_H` (xhook `hde64.h`). `VECTRE_PROBE_REPO` defaults to the
repository that contains this folder. The input DLLs, PDBs and header are not
in the repository, and no repository gate depends on these runners.

```powershell
# Start at the checkout root; set the sample paths above before running.
$repo = (Get-Location).Path
$env:VECTRE_PROBE_REPO = $repo
$env:VECTRE_PROBE_OUT = Join-Path $repo 'target/probe-repeat-20261008'
Set-Location (Join-Path $repo 'tools/probes/gui-pipeline-20261008')
# Optional: VECTRE_PROBE_URL.
python capture.py
python pdb_truth.py
python graph_review.py
python surface_review.py
python compiler_review.py
python schema_review.py
python search_review.py
python census_review.py
python witness_dump.py
python semantic_review.py
python interproc_review.py
python chain_review.py
python layout_review.py
python stability_review.py
python stability_glance.py
python boundary_review.py
python cli_review.py
python metrics_review.py
python additional_review.py
```

`cli_review.py` creates its own malformed PE copies, reads them with an owned CLI
subprocess and bounds each call at 15 seconds. A timeout is an observation at
that harness bound, not the shipped hostile-policy timeout. It never kills the
user GUI. No GUI navigation, patches, rename/comment/project changes or restarts.

Important distinctions: `search` scans mapped code and data; `find_bytes` scans
mapped executable sections. `find_bytes` returns `hits`, not `items`; its total
and truncated fields describe the scan cap, and a next cursor describes page
continuation. `search` totals describe each returned page. Missing external C
declarations are tolerated only in the internal flow screen; this is not a link
or recovered-call-ABI proof. Layout name/order repairs are an explicitly separate
diagnostic variant; raw broken C is retained. `SameError` is never a semantic pass.

Raw data/large compiler outputs are local ignored artifacts in the original run.
This directory keeps the reproduction harness in Git-visible files so another
agent can rerun it and review the findings without depending on those artifacts.

The original analysis inputs are not distributed. Set the documented environment
variables to authorized paths for that experiment. The `target/private-inputs/`
paths are local placeholders, not fixtures provided by the project.
