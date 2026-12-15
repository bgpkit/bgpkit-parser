# bgpkit-parser — Agent Instructions

## Project Overview

`bgpkit-parser` is a Rust library for parsing MRT/BGP/BMP data. It provides both a library API and a CLI (`bgpkit-parser` binary).

Key features defined in `Cargo.toml`:
- `default` — `parser` + `rustls`
- `parser` — core parsing (bytes, chrono, regex, zerocopy)
- `cli` — command-line interface (clap, env_logger, serde, serde_json)
- `rislive` — RIS Live WebSocket support (serde, serde_json, hex)
- `serde` — serialization support
- `local` — local-file parsing helpers
- `wasm` — WebAssembly bindings
- `ts-rs` — TypeScript type generation for the WASM bindings
- `native-tls` / `rustls` — TLS backend selection
- `xz` / `lz` — optional compression algorithms

## Build & Test Commands

### Building
Always build with `--all-features` and include examples:
```
cargo build --all-features --examples
```

### Testing
Always run tests with `--all-features`:
```
cargo test --all-features
```

### Linting
Always run clippy with `--all-features`:
```
cargo clippy --all-features
```

The pre-push hook uses the stricter form below; run it before pushing if you want to match the exact CI check:
```
cargo clippy --all-targets --all-features -- -D warnings
```

### Formatting
`cargo fmt` does not accept `--all-features` (formatting is feature-independent):
```
cargo fmt
```
To check formatting without modifying files:
```
cargo fmt -- --check
```

### Documentation
`README.md` is **auto-generated** from `src/lib.rs` doc comments via [`cargo-readme`](https://github.com/livioribeiro/cargo-readme).

- Edit documentation in **`src/lib.rs`** (inside the top-level `//!` doc comment block), not in `README.md` directly.
- After editing `src/lib.rs`, regenerate `README.md`:
  ```
  cargo readme > README.md
  ```
- The pre-push hook runs a `cargo readme` diff check; if `README.md` is out of sync with `src/lib.rs`, the push will be rejected.
- If you do not have `cargo-readme` installed:
  ```
  cargo install cargo-readme
  ```

## Pre-push Checks

A `.git/hooks/pre-push` script performs three checks in order. It is a local hook: it is not versioned in this repository (a fresh clone only has `.git/hooks/pre-push.sample`), pull-request CI does not run the README check (only the release workflow does, at tag time), so run these commands yourself before pushing changes that touch `src/lib.rs`:

1. **Formatting**: `cargo fmt --check`
2. **README sync**: `cargo readme > TMP_README.md && diff -b TMP_README.md README.md`
3. **Clippy**: `cargo clippy --all-targets --all-features -- -D warnings`

If any check fails, the push is aborted. Fix the issue, commit, and push again.

## Review Guidelines

Reviewers, human or automated, should treat a violation of the following as a blocking finding.

### Output parity

- A change described as a refactor, performance improvement, or bug fix must not alter observable output. For the PSV export, existing reference inputs must still produce the same SHA-256. An output change that the pull request does not declare and justify is blocking.
  Safe path: state the intended output change and update the reference hash in the same pull request.

### Public API and serialization contracts

- Do not silently change the public API. Exported type and field names, trait impls, `Display` and `serde` output, and CLI flags are consumed by spectrum, monocle, broker, pybgpkit, and the WASM bindings. Renaming or removing a public item, or changing a serialized field, is blocking unless the pull request carries the downstream update or an explicit breaking-change note.
  Safe path: add the new item and deprecate the old one.

### Parser robustness

- New code on a path reachable from MRT/BGP/BMP input must not panic. `unwrap()`, `expect()`, slice indexing, and arithmetic on a length or count field are blocking when the value comes from the input rather than from a compile-time constant or a validation the reviewer can point to on the same path.
  Safe path: return the crate's error type.

Mechanical checks are out of scope for review: formatting, clippy, changelog wording, and test naming are enforced by CI.

## Code Coverage (Codecov)

CI uploads coverage to Codecov on every push and PR. The `codecov.yml` at the repo root configures ignored paths, thresholds, and PR comment layout.

### Finding uncovered lines in a PR

Use `scripts/coverage-misses.sh` to get exact line numbers for uncovered patch lines via the public Codecov API v2 (no token needed):

```bash
./scripts/coverage-misses.sh <PR_NUMBER>
```

Example output:

```
📄 src/parser/bgp/attributes/attr_26_aigp.rs
   Coverage: 85.29%  |  Patch misses: 10 lines
   Uncovered lines: 20, 21, 22, 27, 28, 29, 30, 50, 76, 91
```

This is more actionable than the Codecov PR comment, which only shows miss counts with links to codecov.io. After running the script, use `read` on the file to inspect the uncovered lines.

### How it works

The script calls:
1. `GET /compare/impacted_files?pullid=N` — lists files with patch misses
2. `GET /compare/segments/{file_path}?pullid=N` — returns line-by-line coverage (`head_coverage: 1` = uncovered, `0` = covered, `null` = non-code)

These endpoints are public and documented at https://docs.codecov.com/reference.

### When to check coverage

Before pushing a new feature, run the script on your PR to identify lines that need tests. The pre-push hook does NOT gate on coverage — coverage checks in CI are informational (non-blocking, 10% threshold).

## Notes

- The `bgpkit-parser` binary requires the `cli` feature (`required-features = ["cli"]`).
- Examples under `examples/` may require specific features (see `[[example]]` entries in `Cargo.toml`).
- Benchmarks use Criterion (`[[bench]]` entries).

## Changelog Conventions

When documenting changes in `CHANGELOG.md`:

- **Contributor attribution**: every PR reference in a changelog entry names the PR author inline in the same parenthetical, for example `([#394](https://github.com/bgpkit/bgpkit-parser/pull/394) by @mhmtkcn)`. Write the handle as plain text (`@handle`, never a markdown link) so GitHub renders it as a mention. Do not add a `### Contributors` subsection; the inline byline is the attribution.
  - Example: `* ATOMIC_AGGREGATE survives element-to-MRT conversion: ... ([#394](https://github.com/bgpkit/bgpkit-parser/pull/394) by @mhmtkcn).`
  - Use plain `@handle` text (not markdown links like `[@mhmtkcn](https://github.com/mhmtkcn)`) — the automated release tool copies CHANGELOG verbatim, and the inline mention flows into the GitHub release notes.

## Finding Missing Implementations

When looking for incomplete or missing BGP attribute implementations, check `src/parser/bgp/attributes/README.md`. This file contains:

1. **Unit Test Coverage** table — lists fully implemented attributes with RFC references
2. **Known Limitations** table — lists attributes that are:
   - Type defined in `AttrType` enum but have no parser (e.g., PMSI_TUNNEL, BGPSEC_PATH)
   - Model structs exist but parser/encoder not yet implemented (e.g., AIGP, ATTR_SET)

Use this file to identify which attributes need implementation work and their corresponding RFCs.
