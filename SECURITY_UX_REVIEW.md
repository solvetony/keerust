# KeeRust security and UX review

22 December 2026 · KeeRust 0.1.0 · Rust 2024 · Desktop application and Flatpak

This review covers the first-party desktop application, vault operations, SSH integration, clipboard, Auto-Type and packaging. Priorities reflect potential impact. Findings describe source observations and proposed improvements. The original findings below describe the pre-change source. Line numbers refer to that revision.

## Implementation follow-up

The two exclusions are SSH handoff token transport and administrator guidance for memory locking. The following status supersedes the original validation notes at the end.

| Area | Changes and limits |
|---|---|
| IntentAIOps | The picker receives only labels. The worker reads records individually and returns one selected host. Closing the picker stops the worker. Filtering, sorting, keyboard activation and SOCKS controls use the original host index. |
| Receiver | Install once from KeeRust in `~/.local/share/keerust/ssh`. The Flatpak no longer has permission to manage the old copy in `~/.local/bin`. The new receiver disables core dumps, locks the mapping and releases the key on SSH exit or after 120 seconds. This is a time limit. Authentication retries after that point can fail. |
| Locking | Screen lock relies on portal events. Suspend detection checks elapsed suspended time on resume in the GTK dialog loop. Switching users without a portal event is unverified. Security settings include optional YubiKey removal locking and a maximum session duration across tabs. Expiry requires fresh authentication. |
| Saves | Cooperating writers lock the parent directory, check the destination snapshot and synchronize the directory. Unrelated files in that directory can briefly wait for one another. An encrypted upgrade backup is optional. CSV export offers a separate spreadsheet mode. |
| Decoder scratch | Indexed RQDBX and its write staging do not pass entry or attachment plaintext through gzip. Opening or importing compressed KDBX, including a gzip stream being resaved as RQDBX, still uses the gzip decoder. KeeRust wipes its own attachment staging pages on drop but does not guarantee erasure of the decoder's internal window. |
| Desktop | Settings have section defaults. Permissions distinguish saved approval from a live session and offer reset, refresh and USB release. Unlock failures keep retry factors and put details in an expander. History has timestamps, comparisons and preview. Attachment size is fetched on demand. |
| Search | Results stay visible but disabled during refresh. The view shows scope, counts and matching titles. Persistent details contain catalog metadata only. Usernames are searchable but are not cached or highlighted in the list. |
| Release | The packaging script checks the extracted helper and permissions and runs native tests at two scales. The offline advisory scan requires cargo-audit and a local advisory database. Builds without these prerequisites emit a warning and skip that scan. |

### Remaining differences

- The main details panel does not fetch protected values. Use the editor for field actions. Selection restoration does not cover every focus and scroll transition.
- Entry editing and advanced tabs are separate. Custom attributes retain the existing storage protection behavior. There is no per-field protection switch.
- GTK and Dioxus share some definitions, including format limits. Their actions and preferences are not fully consolidated.
- Verify GNOME 50 screen locking, suspend, switching users and hot unplug with a physical key. Exercise saves through the document portal with two instances. Test passphrase prompts, cancellation and long-running SOCKS sessions on the host.

## Security findings

### High · IntentAIOps loads every host’s secrets

The worker decrypts every host, collects the results, serializes the collection and sends it to the desktop process. The UI retains all SSH credentials and private keys while the user chooses a host. This increases both the number of plaintext secrets and the time they spend in memory.

Return only host identifiers and addresses for the picker. Where addresses are encrypted, read one record at a time and discard its secrets immediately. Keep encrypted records in the worker, retrieve the selected credential on demand and clear it after handoff. Terminate the worker on cancellation and database lock. Test that the list response never includes credentials, including for unselected hosts.

[Decryption](src/desktop/intent.rs#L252) · [Worker communication](src/desktop/intent.rs#L297) · [Host picker](src/desktop/intent.rs#L410)

### High · SSH key lifetime

The receiver holds the sealed memfd until OpenSSH exits. Long-lived shells and SOCKS tunnels can keep the key available for hours. Access to the receiver’s descriptor depends on Linux process permissions. The receiver has a separate entry point from the hardened desktop process.

Investigate a reliable authentication-completion signal before shortening key lifetime. Disable receiver core dumps and evaluate memory locking. Verify that OpenSSH can still read the identity and prompt for encrypted key passphrases. Test disconnects, cancelled authentication and tunnels.

[Receiver](src/bin/keerust-ssh-receiver.rs#L61) · [Memfd creation](src/desktop/intent_handoff.rs#L188) · [Linux descriptor access rules](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)

### High · Flatpak access to host executables

The package grants write access to the entire `~/.local/bin` directory. Hiding IntentAIOps in Settings leaves that permission in place. A compromised app could modify unrelated user executables.

Move the helper and handoff socket to a dedicated directory such as `~/.local/share/keerust/ssh` and scope the Flatpak permission to that directory. Plan migration for existing installs. Preserve checksum verification, known-version upgrades and rejection of unknown binaries.

[Packaging](scripts/package-linux.sh#L62) · [Receiver verification](src/desktop/intent_handoff.rs#L30) · [Flatpak permissions](https://docs.flatpak.org/en/latest/sandbox-permissions.html)

### High · Desktop lock and suspend

The desktop uses an inactivity timer. The review found no explicit GNOME session-lock or suspend event handling. A user could return to an unlocked vault before the timer expires.

Lock every database on screen lock, suspend and user switching. Clear the clipboard and terminate credential workers. Require authentication after resume. Consider optional locking on YubiKey removal. Validate event delivery under GNOME 50 and restricted Flatpak D-Bus permissions, including while modal dialogs are open.

[Idle handling](src/desktop/gtk.rs#L2140) · [Database locking](src/desktop/mod.rs#L984)

### Medium · SSH handoff token exposure

The typed command includes a short-lived bearer token. It can appear in shell history and process arguments. The handoff also checks the peer UID and expires after 45 seconds. The relevant exposure is during the active handoff.

Investigate a protected channel that authenticates the intended receiver without placing the token in terminal input. Preserve the single-use behavior, expiry and same-user check. Test replay, cancellation and competing requests.

[Command construction](src/desktop/intent_handoff.rs#L209) · [Peer verification](src/desktop/intent_handoff.rs#L227)

### Medium · Concurrent saves and durability

Snapshot checks and atomic replacement protect against many interrupted saves. Two writers can still validate the same snapshot before either replaces the destination. The later write could discard the earlier one.

Coordinate cooperating writers with a stable lock file. Revalidate under the lock, synchronize the parent directory after replacement and test simultaneous edits from two instances. Offer an encrypted backup before upgrades. Verify behavior through the Flatpak document portal.

[Snapshot comparison](src/vault/limits.rs#L88) · [Database persistence](src/vault/manage.rs#L199) · [RQDBX persistence](src/vault/indexed.rs#L452)

### Medium · Spreadsheet interpretation of CSV

The exporter quotes fields and warns about plaintext passwords. Spreadsheet applications may still interpret field contents as formulas. Keep standard CSV for interoperability and offer a separate spreadsheet-safe option that explains how values are transformed.

[CSV export](src/vault.rs#L1610) · [Confirmation](src/desktop/mod.rs#L1172)

### Medium · Unlock-factor retention

The unlock dialog explains that factors remain cached while the database is open. Offer a shorter retention policy for sensitive sessions. Verify cleanup after locking, closing a tab, worker failure and application exit. Document the effect on YubiKey prompts.

[Unlock dialog](src/desktop/gtk.rs#L1773) · [Worker cleanup](src/desktop/mod.rs#L1956)

### Medium · Permission restoration failures

Automatic restoration discards the request error. Distinguish a saved token from a working portal session and provide a recovery action in Settings. Keep normal copy and Auto-Type operations free of extra confirmation dialogs.

[Permission handling](src/desktop/clipboard.rs#L135)

### Low · Memory protection guidance

The app distinguishes targeted locking from full-process locking. The suggested system configuration affects other processes belonging to the same user. Show the effective limits, active protection level, scope of any administrator changes and rollback instructions together.

[Memory protection](src/desktop/protection.rs)

## Existing protections to preserve

- Flatpak network isolation and restricted session D-Bus access.
- Main-process core dump suppression, non-dumpable state and no-new-privileges enforcement.
- Targeted memory locking, zeroization and optional full-process locking.
- Sealed SSH memfd, receiver SHA-256 verification and rejection of unknown binaries.
- Clipboard expiry, independent file-size limits and atomic database replacement.
- Mandatory formatting, Clippy and release tests.
- Existing database formats, YubiKey behavior and RQDBX compatibility.

[Process hardening](src/main.rs#L8) · [Packaging checks](scripts/package-linux.sh#L14)

## UI and UX recommendations

### Main window

**High priority**

- Add a persistent details panel with protected fields masked until requested.
- Preserve selection, scroll position and keyboard focus after operations.
- Make database lock status prominent and distinguish locking from closing.
- Clarify Save. Its availability depends on entry selection and it shares the entry-editing path. Where edits save immediately, show a “Changes saved” status and reserve Save for a genuine database-wide operation.

**Medium and low priority**

- Group related toolbar actions and let users choose visible entry columns.
- Remember the group-pane width across launches without recording database paths.
- Show consistent entry and result counts. Improve empty-group and empty-database states.

[Action availability](src/desktop/gtk.rs#L2129) · [Save handling](src/desktop/mod.rs#L1268)

### Opening a database

Use a compact form with aligned database, password, key-file and YubiKey controls. Show format and size near the database name. Place the keyboard layout and a distinct Caps Lock indicator beside the password field. Separate USB connection state from the selected slot and touch requirement.

Keep focus in the password field after failed authentication. Retain selected factors only during retries. Put technical details in an expandable error section. Preserve the separate progress view for authenticated loading.

### Settings

| Section | Controls |
|---|---|
| General | Toolbar, appearance and search behavior |
| Security | Inactivity, desktop lock and memory protection |
| Clipboard | Expiry and clipboard manager detection |
| Auto-Type | Focus, Tab and typing speed |
| Password Generator | Length and character sets |
| File Limits | Independent limits by format |
| Tools | IntentAIOps, GPG Master and SSH receiver |
| Permissions | Wayland, USB and portal sessions |

Use bounded numeric controls, adjacent units and consistent label alignment. Provide section-specific defaults and identify settings that require a restart.

[Settings](src/desktop/gtk.rs#L2840)

### Entry editor

Organize the editor into Entry, Advanced, Attachments, Auto-Type and History tabs.

| Field | Proposed interaction |
|---|---|
| Title | Prominent heading |
| Username | Copy and Auto-Type |
| Password | Reveal, copy, generate and Auto-Type |
| URL | Open and copy |
| Notes | Resizable multiline area |
| Custom attributes | Editable table with per-field protection |
| Attachments | Filename, size, export and delete |
| History | Timestamp, changed fields and restoration preview |

Load attachment contents on demand. Mark historical versions read-only. Automatically conceal revealed passwords after a configurable interval. Preserve pending edits through recoverable failures and clear them on lock.

### Search

The asynchronous search already debounces input and tracks stale results. Clearing the model on each change can briefly leave a blank list. Retain the previous results during refresh, disable stale actions and show progress. Hide previous results when switching databases or locking.

Highlight matching titles and usernames, show the search scope, provide a clear button and restore the previous group and selection when clearing the query.

[Search implementation](src/desktop/gtk/browser.rs#L366)

### IntentAIOps

Keep the host list limited to hostname and address. Add sorting and filtering, support Enter and double-click to connect, and select the stored authentication method automatically. Give SOCKS tunneling a separate action and local-port field. Show receiver status, the current settings file and actionable connection errors outside the host list.

### Permissions

Show active state and an appropriate recovery action for each integration.

| Integration | Example state | Action |
|---|---|---|
| Auto-Type | Connected | Reset |
| Clipboard | Connected | Reset |
| Clipboard Indicator | Active | Refresh |
| YubiKey USB | Connected | Release |
| SSH receiver | Current | Verify |
| Memory protection | Partial | Instructions |

## Architecture and release checks

Share labels, validation, settings definitions and action availability between the live GTK desktop and Dioxus previews. The File Limits tab illustrates how the two can diverge. Extract cohesive settings, unlock, entry, IntentAIOps, permissions and About modules as those areas change.

Add dependency advisory checks, verification of the receiver embedded in the final Flatpak, previous-version upgrade tests, desktop-lock tests, credential cleanup tests, concurrent save tests and native layout checks at multiple scaling factors.

## Suggested implementation order

1. Isolate IntentAIOps credentials by host.
2. Shorten SSH key lifetime and narrow Flatpak permissions.
3. Handle GNOME lock and suspend.
4. Coordinate database saves and improve durability.
5. Reorganize Settings and permission status.
6. Clarify Save and improve main-window details.
7. Improve entry editing and search.
8. Refine IntentAIOps and GPG Master workflows.
9. Consolidate GTK and Dioxus behavior.
10. Expand release checks alongside each change.

## Validation and limits

Formatting and the default test suite passed. All-feature Clippy completed with pedantic warnings. The source review examined principal first-party security and UI paths. It did not establish exhaustive coverage of every code path.

Live GNOME 50 Wayland behavior, physical YubiKey interactions, dependency advisory scanning and independent cryptographic assessment were outside the completed checks. No new Flatpak was produced.
