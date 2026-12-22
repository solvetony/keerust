# KeeRust security fix comparison

Reviewed 2026-12-17 against local KeePassX `6e441b6` and KeePassXC `ba978178`. The newest shared commit found was `87899536` (2016-09-02). The two histories contain 95 and 3,882 commits respectively after that point. KeeRust builds independently of both trees.

This maps all eight entries in the [KeePassXC 2.8.0-beta1 security section](keepassxc/CHANGELOG.md#security-fixes) plus related fixes identified by searching release notes and commit messages. Commit IDs below refer to the local KeePassXC checkout. The checkout's CVE labels are preserved only where assigned. This is a review of documented changes and existing tests. Unlabelled changes may be missing. An absent feature removes that specific route in the current build. It says nothing about future implementations.

## Eight listed fixes

| Upstream fix | Comparison and evidence | Result for KeeRust |
|---|---|---|
| KDB entry lifetime, CVE-2026-69150, #13500, 6a534f38 and related 20820846 | KeePassX uses an entry pointer index in [KeePass1Reader.cpp](keepassx/src/format/KeePass1Reader.cpp). KeeRust's [import_kdb](src/vault.rs) holds an owned entry per record and a map of group IDs to owned names. It has no entry pointer index. | Specific pointer lifetime mechanism absent. Seven ordinary KDB fixtures passed. No upstream incident fixture tested. |
| Browser entry references, #13580, #13670, #13688 | No browser extension write interface in KeeRust. | Absent |
| Browser message bounds, #13679, 80e68bb4 | No browser native messaging transport. | Absent |
| Windows Pageant shared memory, #13680, e053e1d1 | No Pageant integration. | Absent |
| Importer arithmetic, #13682, 70e439eb | KeeRust limits group and entry counts before adding them (65,536 and 100,000), caps each KDB field at 1 MiB before allocation and uses exact reads and fixed-width conversions. No OPUX or OpData01 reader. | Relevant bounds present by inspection. Fixture success does not cover every boundary. |
| Secret Service protected attribute listing, #13674, 07c102d9 | No Secret Service provider. Local search tests exclude the sample password. Local search and D-Bus enumeration are different interfaces. | Provider absent |
| Windows clipboard exclusion, #13352, 0d69edd8 | KeePassX has a [clipboard implementation](keepassx/src/gui/Clipboard.cpp). KeeRust supports timed Linux clipboard ownership and signals sensitive data with a MIME hint. | Windows backend absent |
| Decompressed memory clearing, #13677, 2094ac52 | KeePassX uses [QtIOCompressor](keepassx/src/streams/qtiocompressor.cpp). KeeRust uses flate2 1.1.11 with miniz_oxide 0.9.1 in the active dependency tree. Field wiping does not establish erasure of decoder scratch space. | **Unverified**. No evidence of equivalent clearing across all exit paths. |

## Additional published changes

| Upstream references | Current evidence |
|---|---|
| KeeShare inference #10266, 72fc0069, import handling 6bcb901a and 13f56db7 | No KeeShare synchronization, shared attachment store or KeeShare import. No general claim about compressed ciphertext lengths. |
| Browser access across open databases #3480, passkey dialogs 300f0801, SSH parsing #12606, Secret Service teardown 736df769 | Those services and dialogs are absent. |
| Linux build hardening 8a942422 and CLI core dumps 9cfc862b | The packaged Linux ELF shows PIE, GNU_RELRO, BIND_NOW and a non-executable stack. The Linux executable sets and verifies [non-dumpable mode](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) and zero soft and hard [core limits](https://man7.org/linux/man-pages/man5/core.5.html) before processing commands. Startup fails if either check fails. This applies to the executable only. These ELF properties do not establish process isolation. |
| Lock-time memory clearing #3824, tab lifetime 30e1fa5d, Quick Unlock eee25a1c | No Qt tabs or Quick Unlock cache. Window titles, group names and edit drafts use zeroizing storage, including draft props. Rendered snapshots and Dioxus internal copies are outside that guarantee. [Session tests](tests/containment.rs) exercise simulated incidents, worker lifetime and denied requests. **No proof of memory erasure, OS monitoring or kernel network confinement.** |
| Clipboard clearing #342, 0aa029d5, Klipper 08a36b4d, Windows history 4b5248ee | GTK clipboard ownership and optional Wayland portal transfers have private tests. [Clipboard Indicator](integrations/README.md) detection supports a strict copy block. External history deletion is unavailable. |
| Auto-Type focus 35af1c66 | [Typing tests](tests/typing.rs) pass with simulated focus loss, permission loss, lock and incident. Direct execution also rejects disabled entries and groups before emitting any input. GNOME Wayland delivery and focus changes remain untested. |
| Attachment privacy #6363, #6606, #5034, #7083 | Import callbacks expose attachment data. No automatic desktop attachment extraction or viewer launch. Exported file permissions outside the library remain the caller's responsibility. |
| Command prompt masking #5542, OpenSSL configuration b7ad8b47 and 12ef38c1, zxcvbn 3e76f7af | No entry command launcher, OpenSSL dependency in the active Cargo graph or bundled C zxcvbn. This excludes driver internals. |
| Unsafe saves #2889, locked writes #1219, key changes #34 | [Fixture tests](tests/fixtures.rs) and [RQDBX tests](tests/rqdbx.rs) cover failed writes, conversion, tamper rejection and rekey. Filesystem interruption and simultaneous desktop lock/save are unverified. |

## Validation record

- `cargo test --offline --locked --all-targets` passed 36 tests including the Linux dump policy readback and direct Auto-Type denial. CUDA hardware validation runs separately. The four token tests used synthetic responses. No physical YubiKey or personal vault was used.
- `cargo tree --offline --locked` checked selected dependencies. `readelf -h -lW -d dist/keerust-linux-x86_64` checked the existing packaged binary.
- Use `git -C keepassxc show --stat <commit>` for the referenced changes. See also [upstream security reviews](https://keepassxc.org/audits/). Their conclusions apply to the reviewed upstream versions only.
- Database and YubiKey implementations remain unchanged. Keep real unlock disabled. Before using real secrets, independently validate decompression cleanup, process isolation, worker dump policies and desktop focus handling. CUDA worker and driver memory require separate assurance.
