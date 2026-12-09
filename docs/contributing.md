# Contributing to VectRE

Use [AGENTS.md](../AGENTS.md) for the workspace layout, targeted tests and
build conventions. VectRE uses sibling checkout dependencies; see
[Build from source](../README.md) and the workspace manifest before
attempting a full build. A compatible build is not implied by a public
checkout alone.

## What belongs in a contribution

- Source, reviewed documentation and test fixtures with a clear origin
  and permission to redistribute. Describe how to reproduce a new fixture.
- Use small, synthetic fixtures for bug reports. Prefer screenshots made
  with public samples; check the file banner, paths and metadata first.
- Keep environment and agent configuration, tokens, session transcripts,
  raw process dumps, private PE/PDBs, signature corpora, personal notes
  and build output outside Git. Use the ignored `local-notes/` directory
  or a private workspace for local records.
- Stage explicit paths and review `git diff --cached --stat` and
  `git diff --cached` before pushing. An ignore rule does not remove a
  previous commit or protect a path that is already tracked.

Visibility does not change the project's licensing terms. Preserve any
third-party license or attribution shipped with a fixture.

## Releases

Day-to-day work happens in a private repository. The public repository
receives only reviewed releases, and only through `cargo xtask publish`:

- Each release is one new commit on top of the public `master`. Public
  history is never rewritten and never force-pushed. The release is
  tagged `vectre-vN`.
- The released commit must already be in the private `master` and carry
  the stamp of a green full `cargo xtask check` made on a clean tree.
- The release tree is a curated export. Only paths listed in
  `xtask/publish/allow.txt` are included, and the dry run lists every
  excluded path by folder for review.
- A leak scanner reads every file in that tree. It looks for e-mail
  addresses, user-profile paths, private network addresses, token and
  private-key shapes, names of private local files and runs of raw
  hex bytes. Binary files must be listed in
  `xtask/publish/binary_allow.txt`. Reviewed exceptions are listed in
  `xtask/publish/scan_allow.txt`, keyed to a hash of the exact line, so
  an exception expires when that line changes. Any finding stops the
  release.
- The sibling emulator dependency must be a published r-emu release.
  The release commit records the private source commit, the emulator
  source commit and release tag, and the facts version in its trailers.

Without `--push`, the command is a dry run: it prints the plan and the
findings and changes nothing.
