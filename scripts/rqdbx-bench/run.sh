#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r src assets tests licenses examples Cargo.toml Cargo.lock build.rs COPYING LICENSE.GPL-* "$work/"
cp scripts/rqdbx-bench/vault.rs "$work/src/vault/bench.rs"
cat scripts/rqdbx-bench/hybrid.rs >> "$work/src/desktop/gpg.rs"
if [[ ${1:-} == combined ]]; then
    cat scripts/rqdbx-bench/combined.rs >> "$work/src/desktop/gpg.rs"
fi
cd "$work"
if [[ ${1:-} == combined ]]; then
    printf '\npub mod bench;\n' >> src/vault.rs
    sed -i '/fn from_composite(.*Result<Self> {/a\        let started = std::time::Instant::now();
    /drop(pages);/a\        super::bench::KDF.with_borrow_mut(|v| v.push(started.elapsed().as_secs_f64()));
    ' src/vault/rqdbx.rs
    cargo test --locked --release --offline --all-features --bin keerust rqbench_combined -- --nocapture --test-threads=1
    exit
fi
printf '\n#[cfg(test)] mod bench;\n' >> src/vault.rs
cargo test --locked --release --offline --all-features --lib --bin keerust rqbench_ -- --nocapture --test-threads=1
