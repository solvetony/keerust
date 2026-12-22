#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test "$(rustc -vV | sed -n 's/^host: //p')" = x86_64-unknown-linux-gnu
id=me.hda.KeeRust
bundle=KeeRust-x86_64.flatpak
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
cargo build --release --offline --locked --no-default-features --bin keerust-ssh-receiver
install -m755 "${CARGO_TARGET_DIR:-target}/release/keerust-ssh-receiver" "$root/keerust-ssh-receiver"
KEERUST_RECEIVER_BINARY="$root/keerust-ssh-receiver"
KEERUST_RECEIVER_SHA256=$(sha256sum "$KEERUST_RECEIVER_BINARY" | cut -d ' ' -f 1)
export KEERUST_RECEIVER_BINARY KEERUST_RECEIVER_SHA256
cargo fmt --all --check
if [ -n "${KEERUST_ADVISORY_DB:-}" ]; then
    cargo audit --no-fetch --db "$KEERUST_ADVISORY_DB"
elif command -v cargo-audit >/dev/null && [ -d "${CARGO_HOME:-$HOME/.cargo}/advisory-db" ]; then
    cargo audit --no-fetch
else
    echo "Dependency audit unavailable. Set KEERUST_ADVISORY_DB and install cargo-audit for offline checks." >&2
fi
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --release --all-targets --all-features
cargo test --locked --offline --release --all-features --doc
for scale in 1 2; do
    GDK_BACKEND=x11 GDK_SCALE=$scale xvfb-run -a -s "-screen 0 2560x1800x24" \
        cargo test --locked --offline --release --all-features --bin keerust \
        desktop::gtk::unlock_window -- --ignored --exact
done
GDK_BACKEND=x11 xvfb-run -a cargo test --locked --offline --release --all-features \
    --bin keerust desktop::gtk::native_dialog -- --ignored --exact
cc -Wall -Wextra -Werror tests/usb.c $(pkg-config --cflags --libs gio-2.0 libusb-1.0) -o "$root/usb-test"
G_DEBUG=fatal-warnings "$root/usb-test"
app=$root/app
files=$app/files
doc=$files/share/doc/keerust
mkdir -p "$doc/assets" "$doc/tests/data" "$doc/licenses" "$app/var" dist
python3 scripts/licenses.py --source "$doc"
cargo build --release --offline --locked --features desktop --bin keerust
install -Ds "${CARGO_TARGET_DIR:-target}/release/keerust" "$files/bin/keerust"
cc -Wall -Wextra -Werror -Wno-unused-parameter tests/portal.c $(pkg-config --cflags --libs gio-2.0) -o "$root/portal-test"
cc -Wall -Wextra -Werror -Wno-unused-parameter tests/clipboard.c $(pkg-config --cflags --libs gio-2.0) -o "$root/clipboard-test"
cc -Wall -Wextra -Werror -Wno-unused-parameter tests/indicator.c src/desktop/portal.c $(pkg-config --cflags --libs gio-2.0) -o "$root/indicator-test"
timeout 12 "$root/indicator-test"
timeout 12 "$root/clipboard-test" "$files/bin/keerust"
timeout 12 "$root/clipboard-test" "$files/bin/keerust" expiry
timeout 12 "$root/clipboard-test" "$files/bin/keerust" shared
timeout 12 "$root/clipboard-test" "$files/bin/keerust" extra
for mode in deny allow shortcut shortcut-deny shortcut-cancel login login-cancel login-selected; do
    timeout 30 "$root/portal-test" "$files/bin/keerust" "$mode"
done
install -Dm644 assets/keerust.desktop "$files/share/applications/$id.desktop"
install -Dm644 assets/icons/keerust.png "$files/share/icons/hicolor/512x512/apps/$id.png"
cp COPYING LICENSE.GPL-2 LICENSE.GPL-3 "$doc/"
cp -r assets/licenses "$doc/assets/"
cp tests/data/COPYING tests/data/LICENSE.GPL-* tests/data/README.md "$doc/tests/data/"
cp licenses/DEPENDENCIES.txt "$doc/licenses/"
mkdir -p "$files/lib" "$doc/licenses/native"
install -Dm755 "$KEERUST_RECEIVER_BINARY" "$doc/keerust-ssh-receiver"
cp licenses/native/*.txt licenses/native/LGPL-2.1 "$doc/licenses/native/"
test "$(dpkg-query -W -f='${Version}' libykpers-1-1)" = 1.20.0-5
test "$(dpkg-query -W -f='${Version}' libusb-1.0-0)" = 2:1.0.28-1
for lib in libykpers-1.so.1 libusb-1.0.so.0 libyubikey.so.0 libjson-c.so.5; do
    install -m755 "/usr/lib/x86_64-linux-gnu/$lib" "$files/lib/"
done
set --
for pid in 0010 0110 0111 0114 0116 0401 0403 0405 0407 0410; do
    set -- "$@" "--usb=vnd:1050+dev:$pid"
done
cat > "$app/metadata" <<META
[Application]
name=$id
runtime=org.gnome.Platform/x86_64/50
sdk=org.gnome.Sdk/x86_64/50
META
flatpak build-finish "$@" --command=keerust --socket=wayland --device=dri --filesystem=~/.local/share/keerust/ssh:create --talk-name=org.gnome.Shell.Extensions \
    --env=GDK_BACKEND=wayland --env=GTK_USE_PORTAL=1 "$app"
if [ "${KEERUST_LOCAL_ICON_VALIDATION:-0}" = 1 ]; then set -- --disable-sandbox; else set --; fi
flatpak build-export "$@" "$root/repo" "$app" stable
flatpak build-bundle --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo \
    "$root/repo" "$root/$bundle" "$id" stable
ostree init --repo="$root/check" --mode=archive-z2
flatpak build-import-bundle "$root/check" "$root/$bundle"
ostree --repo="$root/check" checkout --user-mode "app/$id/x86_64/stable" "$root/unpacked"
cmp "$app/metadata" "$root/unpacked/metadata"
test "$(sed -n 's/^filesystems=//p' "$root/unpacked/metadata")" = '~/.local/share/keerust/ssh:create;'
if grep -Eq '^shared=.*network' "$root/unpacked/metadata"; then
    echo "Unexpected network permission" >&2
    exit 1
fi
test "$(sed -n '/^\[Session Bus Policy\]$/,/^$/p' "$root/unpacked/metadata" | sed '/^\[/d; /^$/d')" = 'org.gnome.Shell.Extensions=talk'
if grep -Eq '^(\[System Bus Policy\]|sockets=.*(session-bus|system-bus))' "$root/unpacked/metadata"; then
    echo "Unexpected direct D-Bus permission" >&2
    exit 1
fi
diff -qr "$files" "$root/unpacked/files"
python3 - "$root/unpacked/files" <<'PY'
import hashlib
import pathlib
import sys

files = pathlib.Path(sys.argv[1])
receiver = (files / "share/doc/keerust/keerust-ssh-receiver").read_bytes()
desktop = (files / "bin/keerust").read_bytes()
if receiver not in desktop or hashlib.sha256(receiver).hexdigest().encode() not in desktop:
    sys.exit("The packaged SSH receiver or its SHA-256 differs from the desktop build")
PY
LD_LIBRARY_PATH="$root/unpacked/files/lib" "$root/unpacked/files/bin/keerust" --license | cmp - "$doc/COPYING"
mv "$root/$bundle" dist/
install -m755 "$KEERUST_RECEIVER_BINARY" dist/keerust-ssh-receiver
cd dist
sha256sum "$bundle" keerust-ssh-receiver > SHA256SUMS
sha256sum -c SHA256SUMS
