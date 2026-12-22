# Contributing to KeeRust

1. **Keep changes small.** Solve one problem per pull request. Leave unrelated refactors and dependencies out. Preserve database and YubiKey compatibility. Linux with GNOME on Wayland is the main branch's target; accepted ports would go in OS-specific branches.
2. **Follow BeautifulRust.** Use `rust-best-practices` for Rust changes and `rust-review` for dedicated reviews, as described in [AGENTS.md](AGENTS.md).
3. **Check security for every change.** Review whether the diff affects secrets, permissions, input validation, or compatibility. For behavior changes, run relevant tests and add regression coverage for the failure paths you touch. Use synthetic vaults and test credentials, never real secrets. For documentation-only changes, verify links and check that security claims match the code.
4. **Run the relevant checks.** Follow [Tests and packaging](DEVELOPMENT.md#tests-and-packaging). Keep the checks in [`scripts/package-linux.sh`](scripts/package-linux.sh) mandatory. In the pull request, list what passed and what you could not verify, such as behavior on a live GNOME session or physical YubiKey.
