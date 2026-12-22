# KeeRust BeautifulRust review

Reviewed KeeRust as a Rust 2024 desktop application with a development library. Cargo declares no minimum Rust version. The review used BeautifulRust 1.6.0, Clippy pedantic diagnostics and targeted source inspection. The scope covers Rust idioms and release checks. Native C code and external dependencies need separate review.

## Release requirements addressed

- `scripts/package-linux.sh:7–10` - BeautifulRust preflight. The previous package command could export an unchecked build. The script now runs `cargo fmt --all --check`, Clippy with `-D warnings`, all-target release tests and doctests under `set -eu`. Simulated failures in each required tool stopped packaging.
- `src/desktop/gtk.rs:353`, `src/desktop/portal.rs:16`, `src/vault/indexed.rs:282` - `clippy::undocumented_unsafe_blocks`. Callback lifetimes, session ownership and allocation contracts were implicit. Added local safety explanations and enabled the lint. For example, `// SAFETY: Poll stays in place until the single-threaded callback finishes or is removed.` These comments document assumptions and do not prove FFI correctness.

## Improvements applied

- `src/ui.rs:205,212,231,267`, `src/desktop/mod.rs:44`, `src/desktop/gtk.rs:305`, `src/gpu.rs:131` - `clippy::unwrap_used`. Handle absent selections, missing worker input, layout errors and failed cipher setup explicitly. For example, `child.stdin.take().context("missing worker input pipe")?`. Enabled the lint in production library and binary code. Fixed-length or prevalidated invariants use descriptive expectations where the API is infallible.
- `src/gpu.rs:56`, `src/vault/indexed.rs:281` - `clippy::cast_possible_truncation`. Use checked conversions at native API boundaries, including `i32::try_from(data.len()).context("SQLite allocation size")?`. Existing size limits still apply.

## Consider before publishing the library

- `src/keys.rs:84` and other public fallible functions - `clippy::missing_errors_doc`. Document individual failure conditions. For example, add `/// # Errors` followed by `/// Returns an error when rounds is outside 1..=10_000_000.` to transform. Pedantic documentation and style diagnostics remain advisory.

## Practices to retain

- GPU calibration compares results against the CPU before selecting acceleration.
- Worker communication uses scoped ownership and fallible operations.
- Packaging reimports the Flatpak and compares its files and metadata before publication.
