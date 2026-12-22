# Developing KeeRust

The [README](README.md) covers the desktop preview and migration. Use only the [synthetic fixtures](tests/data/README.md) for development and testing. You do not need a KeePassX or KeePassXC checkout.

## Desktop build

On Linux, install the GTK 3 runtime, the GdkPixbuf SVG loader, GLib/GIO development files, `libykpers-1-dev`, `libusb-1.0-0-dev`, `pkg-config` and a C compiler. SQLite is bundled. Launch the native GTK build with:

```sh
cargo run --release --locked --features desktop
```

The packaged SSH receiver is embedded by the release script. A plain desktop build without that resource cannot install the receiver.

## Headless preview

This build needs a C compiler for bundled SQLite but no display server, USB device or Qt runtime. Commands exercise the UI state before Dioxus renders the HTML. The resulting pages are snapshots, not interactive vaults.

```sh
cargo run --locked --quiet -- --sample > /tmp/keerust-sample.html
cargo run --locked --quiet -- --sample Select Ctrl+E > /tmp/keerust-entry.html
cargo run --locked --quiet -- --sample ChangeDatabaseSettings RQDBX > /tmp/keerust-format.html
cargo run --locked --example migrate_sample -- "$(mktemp -d)"
```

The migration example converts public fixtures and refuses to overwrite existing output. See [`vault::convert`](src/vault.rs) and the [format tests](tests/rqdbx.rs) for supported conversions.

## Tests and packaging

Fetch dependencies with `cargo fetch --locked` before running offline. Install Xvfb and `xauth` for GTK smoke checks, and `dbus-daemon` for isolated portal tests.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --release --locked --all-targets --all-features
cargo test --release --locked --all-features --doc
```

The [release script](scripts/package-linux.sh) also runs native dialog, USB, clipboard and portal checks. The isolated portal tests do not inject input into a live desktop. See the [security and UX review](SECURITY_UX_REVIEW.md) for host checks that still need real GNOME sessions and hardware.

The reference packaging host is x86-64 Debian 13 with Flatpak 1.16+, OSTree, Python 3.11+, the desktop dependencies, `libykpers-1-1` 1.20.0-5, `libusb-1.0-0` 2:1.0.28-1 and the locked Cargo dependencies cached. Use a host with library versions compatible with GNOME Platform 50.

```sh
./build.sh
```

The bundle and `SHA256SUMS` are written to `dist/`. If Bubblewrap cannot create user namespaces on the build host, `./build.sh --local-icon-validation` runs the build-time icon validator outside Bubblewrap. It does not change the installed sandbox or skip release checks. After dependency changes, run `python3 scripts/licenses.py --write` and review the notices.

## Optional acceleration

Use `flatpak run me.hda.KeeRust --gpu-check` to check whether the packaged build can use the host's NVIDIA driver and Flatpak driver extension. This only calibrates with public inputs; CPU fallback remains available. Do not grant extra device access to force acceleration. See the [RQDBX benchmark guide](scripts/rqdbx-bench/README.md) for repeatable vault measurements.
