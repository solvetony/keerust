# KeeRust

KeeRust is a local password manager for **Linux with GNOME on Wayland**, inspired by [KeePassX](https://github.com/keepassx/keepassx) and [gpg4usb](https://www.gpg4usb.org/). It combines a familiar vault interface with the **RQDBX** format and tools for **OpenPGP** and **SSH**.

| What's new compared with KeePassX | Why it matters |
|---|---|
| **Indexed RQDBX vaults** | Open an entry directly rather than scanning an encrypted stream. A direct edit rotates that entry's key without rewriting other entry records. |
| **Rust vault core** | Safe Rust checks ownership and borrowing at compile time, preventing errors such as use-after-free in that code. This guarantee does not extend to native libraries or replace a security review. |
| **GNOME Wayland integration** | Desktop portals provide Auto-Type, clipboard and YubiKey access without requiring an X11 session. |

[Install](#install-on-gnome) | [Compare apps](#keepassx-vs-keepassxc-vs-keerust) | [Compare formats](#database-compatibility) | [OpenPGP and SSH](#openpgp-and-ssh) | [Settings](#settings)

## Install on GNOME

The intended setup is **x86-64 Linux, GNOME 50 on Wayland, and Flatpak 1.16+**. Ubuntu with GNOME is the reference desktop for setup instructions. GNOME's desktop portals handle file selection, clipboard sharing, simulated keyboard input, shortcuts and USB approval. Other desktop environments may not provide the same portal features. No NVIDIA GPU or GNOME Shell extension is required.

From the directory containing the release bundle and its published checksum:

```sh
sha256sum -c SHA256SUMS &&
  flatpak install --user ./KeeRust-x86_64.flatpak &&
  flatpak run me.hda.KeeRust
```

The checksum detects corruption, not publisher identity. Verify where the bundle and checksum came from. Installation may download the GNOME Platform 50 runtime from Flathub. After installation you can also launch **KeeRust** from GNOME Activities.

1. Open an existing vault with `Ctrl+O`, or choose **Database > New database** to create an RQDBX vault. Select the destination folder, then enter a name without an extension, such as `Personal`. KeeRust creates `Personal` and `Personal.rqkey` in that folder.
2. Back up both files, keeping the `.rqkey` [separate from the vault](#backups-and-migration).
3. Right-click an entry to edit it, copy a field or start Auto-Type. Changes save immediately. `Ctrl+F` searches and `Ctrl+L` locks all open databases.

### Two useful GNOME tweaks

- **Memory locking:** If you see **Partial swap protection**, open it or go to **Help > Flatpak and memory protection**. The dialog shows the effective limit and, if it is low, the Ubuntu steps to raise it to **512 MiB**. This helps keep more sensitive buffers out of swap. It is not the same as locking the entire process or even the entire 512 MiB RQDBX workspace. The change applies to your Linux user account, not just KeeRust. Reboot and recheck the app's status. Avoid an unlimited limit on everyday accounts: any program running as you could pin enough RAM to exhaust the system.
- **Clipboard history:** Use Clipboard Indicator's **Private Mode** to stop all new history, or [patch the user-installed extension](integrations/README.md#patch-clipboard-indicator-on-gnome) to keep ordinary history while skipping items marked as secrets. KeeRust's timer cannot delete items another app has already stored.

## Screenshots

| KeeRust vault | Settings |
|---|---|
| ![KeeRust](fe/public/keerust/keerust.png) | ![KeeRust Settings](fe/public/keerust/keerust_settings.png) |

| GPG Master | SSH Connection |
|---|---|
| ![GPG Master](fe/public/keerust/gpg_master.png) | ![SSH Connection](fe/public/keerust/ssh_connection.jpg) |

| RQKey Hide |
|---|
| ![RQKey Hide](fe/public/keerust/RqkeyHide.png) |

Images also live in [`fe/public/keerust/`](fe/public/keerust/) on the project site.

## KeePassX vs KeePassXC vs KeeRust

| | [KeePassX 2.x](https://github.com/keepassx/keepassx) | [KeePassXC](https://keepassxc.org/docs/) | KeeRust |
|---|---|---|---|
| Best fit | Opening or migrating a legacy vault | Cross-platform access and the KeePass ecosystem | GNOME Wayland, indexed vaults, OpenPGP and SSH |
| Project | Archived C++/Qt app | Maintained C++/Qt fork of KeePassX for Linux, macOS and Windows | Rust core and native GTK desktop for Linux |
| Vault format | Legacy KDBX | KDBX 3.1 and 4.x | RQDBX for new vaults; supports selected KDBX profiles |
| Desktop tools | Traditional desktop Auto-Type | Browser extension, TOTP and SSH agent integration | Portal-based Auto-Type and clipboard, [GPG Master and IntentAIOps (SSH Connection)](#openpgp-and-ssh) |

**Sharing a vault with KeePassXC or another KeePass client? Keep it in a KDBX profile both apps support.** KeeRust is not a drop-in KeePassXC replacement. It does not offer KeePassXC-Browser integration, and its IntentAIOps tool is not a system SSH agent.

Coming from KeePassX? **Tools > Import KeePassX settings** can read `~/.config/keepassx/keepassx2.ini` for toolbar visibility and supported clipboard and idle-lock timers. It does not import recent vault or key-file paths.

## Database compatibility

| Format | What KeeRust can do | Where else it works |
|---|---|---|
| **RQDBX 1.0** | Create, open and edit. Requires the matching `.rqkey`. | KeeRust only. |
| **KDBX 4.1** | Open and edit supported profiles. Saves stay in KDBX 4.1. | KeePassXC and other clients that support the profile. |
| **KDBX 4.0** | Open and edit supported profiles. Saves stay in KDBX 4.0. | KeePassXC and other clients that support the profile. |
| **KDBX 3.1** | Open and edit supported legacy profiles. Saves stay in KDBX 3.1 but may change encryption and compression settings. | KeePassX 2.x, KeePassXC and other compatible clients. |
| **KDBX 3.0** | Open supported legacy profiles. Saving edits writes KDBX 3.1. | Compatible KeePass clients. |
| **KDBX 2.x** | Open supported legacy profiles. Saving edits writes KDBX 3.1. | Older KeePass clients; KeePassXC can open and upgrade these files. |
| **KDB 1.x** | Import into a new RQDBX vault. Groups are flattened; there is no KDB writer. | KeePass 1.x; KeePassXC can import KDB into KDBX. |

For **KDBX 4.0 and 4.1**, KeeRust supports AES-256, ChaCha20 and Twofish with Argon2d or Argon2id v1.3. Supported Argon2 settings are 1 to 256 MiB of memory, 1 to 10 passes and 1 to 16 lanes. KeeRust does not support AES-KDF for KDBX 4.x.

Compatibility depends on the file's settings, not its extension alone. Keep the original file and all its unlock factors. With a YubiKey, use the original challenge-response slot; detection can find a working slot but cannot tell you which one a vault was saved with. **File Limits** can also reject files that otherwise use a supported format.

**Save database as** makes an encrypted copy in the current format, not a conversion. The [Rust library](src/vault.rs) supports conversion to KDBX 4.0, 4.1 and legacy 3.1 where the source permits it. CSV export is **plaintext**, not a safe substitute for a vault backup.

## RQDBX 1.0

KDBX stores the vault as an encrypted stream. RQDBX uses SQLite as a container for an encrypted directory and separately encrypted entries, attachments and metadata. KeeRust can fetch one entry through the directory rather than going through every other entry. Normal SQLite tools cannot read the passwords. Searches and full checks still need to visit multiple records.

KeeRust writes RQDBX entries and attachments without gzip, including during staging. If a `.rqdbx` file contains a supported gzip-compressed KDBX 4 stream, the desktop offers to resave it in place as indexed RQDBX 1.0 and shows progress. This creates a required `.rqkey`; back it up separately. You can decline and open the original without resaving. KDBX reads and imports can still use gzip, whose internal decoder buffers are not guaranteed to be wiped.

| What changes | RQDBX 1.0 | KDBX 4.x | Legacy KDBX 3.1 |
|---|---|---|---|
| Open a record | The directory points directly to it. | Process the encrypted stream. | Process the encrypted stream. |
| Edit a record | A direct edit gives that record a new key; other entries can keep their existing ciphertext. | KeeRust rewrites the encrypted stream. | KeeRust rewrites the encrypted stream. |
| Unlock cost | Fixed Argon2id profile with 512 MiB of working memory, even for small vaults. | Configurable; KeeRust accepts a subset of Argon2 profiles. | AES-based key derivation, within KeeRust's round limit. |
| What you need to restore | The vault, its matching `.rqkey` and all configured unlock factors. | The vault and all configured unlock factors. | The vault and all configured unlock factors. |

RQDBX uses two hybrid public-key pairs to protect the vault's root key: **ML-KEM-1024 + X448** for encryption and **ML-DSA-87 + Ed448** for signing. Both depend on the same `.rqkey`, not two separate unlock factors. KDBX does not require public-key algorithms for the vault. This is a design difference, **not a security rating**. RQDBX has not had an independent cryptographic review. See the [technical format comparison](KDBX_4_1_VS_RQDBX_1_0.md) for details and limits.

### Backups and migration

**Losing every copy of `.rqkey` makes the vault and its backups unrecoverable.** The `.rqkey` is not password-encrypted. It is required in addition to any password, optional key file or YubiKey you configured. Changing the master password does not replace it.

1. To migrate a KDBX vault, open it and choose **Database > Upgrade to RQDBX 1.0**. Use a new name. KeeRust verifies the new copy and leaves the original open and unchanged.
2. Back up the new vault and its matching `.rqkey`. Close the vault, then move the key to separate protected storage. Do not sync or archive both files together by default.
3. Reopen using **Choose RQKEY** and the original unlock factors. Keep the exact original key file and YubiKey slot if you used them. Test recovery from the backups before relying on them.

### Hide an RQKey in an image

Open **Tools > RQKey Hide**, choose a PNG, JPG, or JPEG cover image and the matching `.rqkey`, then pick a folder or save beside the original. The dialog previews the image, checks the key format, and shows whether the image has enough capacity. Larger or more detailed images work better, especially for JPEG. Edit the output filename if you like. KeeRust verifies the copy before saving it and never overwrites an existing file. In Flatpak, select the original's folder to grant permission to save beside it.

To hide the **RQKey Hide** menu item on a shared machine, enable **Tools > Settings > Tools > Hide RQKey Hide from Tools**. That only hides the shortcut; existing image copies still unlock with **Choose RQKEY**, and `.rqkey` backups are unchanged.

When unlocking, use **Choose RQKEY** to select the image copy in place of the `.rqkey`. KeeRust reads the key into memory; it does not write out an extracted key file. The other unlock factors are still required.

The key is carried by low-order PNG pixel bits or by JPEG frequency coefficients, not by image metadata. Removing metadata alone does not remove it if the image data remains unchanged. The new copy may omit metadata such as color profiles. **This is not encryption.** Someone with the image can extract the key. Resizing, editing, or JPEG recompression can destroy it. Keep a separate protected `.rqkey` backup and use **Verify image** to check a copy without exporting the key. Verification does not tell you whether the key matches a particular database.

## OpenPGP and SSH

| Tool | What it does |
|---|---|
| **GPG Master** | Manage OpenPGP keys in an unlocked vault. Encrypt, decrypt, sign and verify messages without a separate GnuPG installation. **Require post-quantum encryption** is on by default. Turn it off to encrypt for recipients with classical OpenPGP keys. This does not change vault encryption. |
| **IntentAIOps (SSH Connection)** | [IntentAIOps](https://intentaiops.top/) turns natural-language tasks for Linux, FreeBSD, macOS, Windows and Kubernetes into plans you review and approve before execution through your system SSH client. KeeRust only reads saved host profiles from its encrypted vault to help you connect over SSH or start a local SOCKS tunnel. It does not run IntentAIOps tasks. See the [SSH integration guide](integrations/README.md#intentaiops-ssh-keys). |

### Sign a file

For binary files such as `.flatpak` packages, use **Sign file...** directly, not **Sign text**. If you select a binary file with **Open** while one private key is checked, GPG Master offers to sign it without replacing your editor text.

In **Tools > GPG Master**, check one private signing key and choose **Sign file...**. Select the file, then the folder for its signature. KeeRust writes a detached ASCII-armored signature such as `KeeRust-x86_64.flatpak.asc`. It does not modify the original, add it to the vault, or overwrite an existing signature.

### Verify a file

Place the file and its detached `.asc` signature in the same folder. In **Tools > GPG Master**, import the signer's public key if needed and confirm its fingerprint through a trusted channel. Check that key, click **Verify file...**, and select `KeeRust-x86_64.flatpak.asc`. KeeRust removes the final `.asc` and checks `KeeRust-x86_64.flatpak` in that folder without changing either file.

Flatpak may grant access only to the selected signature. If a second file picker opens, select the original file (without `.asc`) to grant access to it.

Alternatively, with the signer's public key imported into GnuPG, run this from the folder containing both files:

```sh
gpg --verify KeeRust-x86_64.flatpak.asc KeeRust-x86_64.flatpak
```

Use the actual paths if the files are in separate folders. For GnuPG versions without hybrid OpenPGP support, sign with a compatible classical key.

### Turn off IntentAIOps

Select **Tools > Settings > Tools > Hide IntentAIOps from Tools**.

| What changes | What stays the same |
|---|---|
| The menu item disappears. New IntentAIOps launches from KeeRust are blocked. Permissions shows the SSH receiver as **Hidden**. | Vault access, normal Auto-Type, GPG Master and YubiKey access are unaffected. |
| KeeRust no longer starts new SSH or SOCKS actions through this tool. | Existing connections keep running. Saved profiles, the installed receiver and the Flatpak filesystem grant are not removed. |

To revoke the Flatpak grant as well, see [Restrict the SSH directory](integrations/README.md#restrict-the-ssh-directory).

## Settings

Open **Tools > Settings**. The table uses the names of the tabs and buttons in that dialog.

| Where | What it controls |
|---|---|
| **Tools > Hide GPG Master from Tools** | Hides the menu shortcut for managing OpenPGP keys and encrypting or signing messages. It does not delete keys or prevent opening GPG key entries. |
| **Tools > Hide RQKey Hide from Tools** | Hides the **RQKey Hide** shortcut that hides an `.rqkey` in a PNG or JPEG image copy. It does not remove existing image copies or change unlock. |
| **Tools > Hide IntentAIOps from Tools** | Blocks new launches of the SSH integration. See [Turn off IntentAIOps](#turn-off-intentaiops). |
| **Permissions > Reset** | Ends shared desktop access, forgets KeeRust's saved approval tokens and releases USB access. Actions can still ask for access when needed. **Request access** turns automatic setup back on; **Release USB** releases the current device. |
| **Auto-Type** | Turn off **Press Tab before Auto-Type** to start in the focused field (the default). Adjust the delay between keys for slow apps. To avoid simulated typing, don't use Auto-Type and decline keyboard access when asked. |
| **Security** | Optionally lock all vaults when a monitored YubiKey is removed, or save an extra encrypted copy before upgrading. Set **Maximum session** to `0` to disable the session cap, not idle lock. Idle lock defaults to **5 minutes** and revealed passwords hide after **15 seconds**. |
| **Clipboard** | Sets how long KeeRust owns a timed copy, **10 seconds** by default. It cannot take copies back from another app. |
| **General** and **Generator** | Hide the toolbar or group column, switch search to **Enter** instead of searching as you type, or omit symbols from generated passwords. Enter-only search is useful with touch-required YubiKeys. |
| **File Limits** | Set separate limits for each database format and for GPG Master text files (default **100 MB** each, adjustable from **1 to 256 MB**). The GPG Master limit also bounds plaintext for encryption, signing and decryption. **Sign file...** and **Verify file...** stream the original file without this editor limit. |

**Auto-Type follows keyboard focus.** The portal cannot verify the target window, so a focus change can send text to the wrong app. **Tools > Auto-Type test** checks typing in a blank editor, and **Shortcut test** checks whether your desktop supports global activation.

## Why this stack?

| Component | Why it's used |
|---|---|
| **Rust** | Ownership and type checking help manage buffers and worker lifetimes in code that handles credentials. They don't guarantee that every copy of a secret is erased. |
| **GTK 3** | Runs the interactive Linux window and dialogs without Qt. Desktop portals provide permission prompts and system file selection on GNOME Wayland. |
| **Dioxus** | Renders headless HTML previews and describes some native dialog layouts. Menu and dialog behavior can be tested without a desktop. The HTML preview is not a web vault. |
| **SQLite via `rusqlite`** | Provides indexed lookups and transactions for RQDBX. KeeRust encrypts records before storing them; SQLite is not the encryption layer. |
| **Flatpak** | Provides a consistent GNOME runtime and limits access by default. The bundle does not request network access or broad home-directory access. It uses portals and grants its SSH helper a dedicated directory. |
| **rPGP** | Powers GPG Master and RQDBX's root protection without depending on a separate GnuPG executable or keyring. |

## Other operating systems

Dioxus makes KeeRust's UI components and headless previews reusable on other operating systems. It does not make the current desktop app portable by itself. A port would still need to adapt the native window, OS permissions, memory protection and integrations such as Auto-Type and YubiKey access.

Contributions for other operating systems are welcome for review. Accepted ports would live in separate OS-specific branches. **Linux with GNOME on Wayland remains the recommended setup and the main branch's target.**

## Flatpak dependencies and permissions

| Dependency | What it's for |
|---|---|
| **Flatpak 1.16+** | Installs the bundle and runs KeeRust in a sandbox. It also supports USB portal access for supported YubiKeys. |
| **GNOME Platform 50** (`org.gnome.Platform/x86_64/50`) | Supplies shared desktop libraries including GTK, GDK and GLib/GIO. Flatpak can download it from Flathub. The GNOME SDK is named in package metadata but is not needed to run KeeRust. |
| **Host desktop portal services** | Provide file chooser, clipboard, keyboard, global shortcut and USB approval interfaces. Specific features depend on the host's portal backend. |
| **`libykpers-1.so.1`** | Handles YubiKey detection and challenge-response. Bundled with KeeRust. |
| **`libusb-1.0.so.0`** | Handles USB transfers and wraps the device handle granted by the USB portal. Bundled. |
| **`libyubikey.so.0`** | Provides YubiKey data helpers used by `libykpers`. Bundled. |
| **`libjson-c.so.5`** | A dependency of `libykpers` for its JSON support. Bundled. KeeRust's IntentAIOps parser uses Rust's `serde_json`, not this library. |
| **Graphics driver extensions** | Supply the matching graphics driver for the sandbox where needed. NVIDIA CUDA acceleration is optional; vault operations can run on the CPU. |
| **Host OpenSSH and bundled SSH receiver** | Only needed for the SSH integration. `/usr/bin/ssh` runs on the host. The receiver is installed only when requested for key-based connections. |

| Sandbox grant | What it enables |
|---|---|
| **Wayland and DRI** | Display the window and use GPU rendering. The bundle does not request X11 access. |
| **Filtered USB enumeration** | Lets the portal offer supported Yubico devices for approval. It does not grant direct access to all USB devices. |
| **`org.gnome.Shell.Extensions`** | Checks whether Clipboard Indicator is installed or active. KeeRust does not use it to change extension settings or history. |
| **`~/.local/share/keerust/ssh`** | Shared directory for the optional SSH receiver and its temporary handoff socket. Hiding IntentAIOps does not revoke this grant. |

The bundle does not request network access or broad home-directory access. Check the package permissions with `flatpak info --show-permissions me.hda.KeeRust`. Portals and local overrides can affect the actual access granted.

## Further reading

- [Contributing to KeeRust](CONTRIBUTING.md)
- [Build, test and package KeeRust](DEVELOPMENT.md)
- [RQDBX and KDBX 4.1 design details](KDBX_4_1_VS_RQDBX_1_0.md)
- [Security and UX review](SECURITY_UX_REVIEW.md), including GNOME and physical YubiKey checks still to do
- [Compatibility test databases](tests/data/README.md)

## License

Original KeeRust code is available under [GPLv2](LICENSE.GPL-2) or [GPLv3](LICENSE.GPL-3), at your choice. The combined Linux desktop distribution uses GPLv3. See [COPYING](COPYING), [icon credits](assets/licenses/ICONS.txt), [fixture notices](tests/data/COPYING) and [dependency notices](licenses/DEPENDENCIES.txt). Run `keerust --licenses` for full notices.
