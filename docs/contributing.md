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
