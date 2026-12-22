# Build and test KeeRust in Docker

Implement the Docker-testable portion of a Rust and Dioxus port of KeePassX for Ubuntu GNOME Wayland. Use RESEARCH.md and the bundled compatibility tests as the behavioral reference. Keep the build and test suite independent of the KeePassX checkout. This task defines the acceptance criteria. Use only synthetic data and copies of repository fixtures. Require no host changes, privileged container, real credentials, hardware, graphical session or running Qt application.

## Reproduce the KeePassX interface

Keep the UX as close to 1:1 as possible. Preserve the native Dioxus menus and runtime actions covered in tests/ui.rs. Reproduce the welcome screen, database tabs, group tree, entry table, toolbar, search, status messages, context menus and dialogs. Match labels, ordering, separators, defaults, keyboard navigation, confirmation flows and enabled states. Keep the original desktop layout and terminology. Avoid a dashboard redesign.

- Preserve the menu order Database, Entries, Groups, View, Tools, Help. Include recent databases, dynamic attribute actions and toolbar visibility.
- Match Linux shortcuts, including Ctrl+N for a new entry, Ctrl+V for Auto-Type, Ctrl+F for search and Ctrl+L for lock.
- Use native RSX components for opening and creating databases, changing the master key, editing entries and groups, generating passwords and configuring settings. Preserve YubiKey selection in both unlock and master-key flows.
- Render Dioxus components headlessly without requiring GTK, WebKitGTK or a desktop launcher. Compare rendered markup against the expected behavior in tests/ui.rs. Exercise action handlers and transitions for closed, locked, unlocked, modified and selection-dependent states. Check focus order in markup. Keep unavailable actions visible but disabled with a reason. List every intentional difference.

## Port behavior using local fixtures

Write behavior tests before implementing each feature. Use tests/data for KDBX 2 and 3 reading, KDBX 3.1 writing, compression, protected fields, Unicode, key files, history, attachments, icons, deleted objects and malformed inputs. Test KeePass 1 import, search, editing, generation, repair and CSV export against the original tests where available. Use temporary files for export and repair. Compare logical contents after save and reopen. Verify interrupted saves, wrong factors and failed challenges leave the original unchanged. Distinguish Rust round trips from independent compatibility evidence.

## Match this fork’s YubiKey protocol exactly

Use a deterministic fake device behind the hardware interface. Verify protocol bytes against the independent vectors in tests/token.rs. Follow RESEARCH.md for the derivation order.

- Test first-device selection, nonblocking probes of slots 1 and 2, serial display, Press and Passive labels, touch waiting, timeout, removal and one reinitialization retry on error.
- Verify the 32-byte master seed followed by 32 bytes of 0x20, the 20-byte HMAC-SHA1 response, response hashing, ordinary factor ordering and final file key. Test absent, device-only and combined factors. Check fresh challenges on save and current-seed verification.
- Cover fixed and variable input recovery behavior separately. Never log factor material. Do not claim physical device compatibility from fake-device tests.

## Exercise Wayland Auto-Type without injecting real input

Port sequence parsing, inherited defaults, title matching, associations and selection behavior as covered in tests/typing.rs. Use fake focus, permission, keyboard and clock providers. Resolve and emit one symbol at a time. Never pass a complete secret to the UI, clipboard or typing backend. Test modifiers, Unicode, unsupported layouts, delays, repeats, focus changes, lock, incident and permission loss. Verify cancellation releases modifiers and suppresses remaining symbols and Enter.

## Test containment and incident response

Use a disposable worker per operation and private inherited pipes. Expose no listening socket. Reauthorize each operation. Stream bounded chunks, validate the entire immutable input before releasing data, avoid retaining a full plaintext database, wipe owned sensitive buffers and exit. Test worker lifetime, input limits, cleanup paths and absence of synthetic secrets in rendered markup, logs and control messages.

Preserve the requirement to lock and exit on another process attempting to read vault memory or obtain unauthorized access to the vault, even when access was denied. In Docker, inject synthetic incident notifications at the monitor boundary and test the real response using disposable child processes. Verify the session latches closed, pending typing stops, the worker and UI harness exit, no automatic restart occurs and a new session requires authorization. Test monitor loss, failed registration, stale events and unauthorized channel use. Do not implement a public listener to attract attempts.

Keep production unlock disabled when monitoring or offline isolation cannot be verified. Limit fake providers to tests. Bundle UI resources locally. Check for external resource references and test denial of network and URL requests at application boundaries using recording fakes. These tests establish application behavior only.

## Completion criteria

Run cargo fmt --check, cargo clippy --all-targets -- -D warnings and cargo test --all-targets for the headless workspace. Include reproducible commands, fixture coverage, menu differences and any failed checks. Separate real subprocess and file tests from simulated platform events.

Exclude live GNOME input, visual desktop parity, physical YubiKey testing, kernel interception, system-wide network enforcement and reopening output in Qt from this task. Do not require host setup or claim those properties were verified. This deliverable is a headless development build for synthetic data.
