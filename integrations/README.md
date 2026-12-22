# Clipboard Indicator

The [upstream extension](https://github.com/Tudmotu/gnome-shell-extension-clipboard-indicator/tree/4fc7beaa80bd8ce272a77d9e99a8964aa5ff2957) checks Private Mode and the focused app’s exclusion before reading clipboard content. It exposes no supported operation to delete a single saved clip. Clearing KeeRust’s selection cannot remove an existing history item. Remove an existing item in Clipboard Indicator itself. KeeRust never edits the extension registry, history or preferences.

Private Mode prevents new clipboard history entries. An exclusion depends on the focused window. KeeRust queries the extension state through the GNOME Shell Extensions service. The reported state does not establish which privacy settings are active.

## Optional source patch

[clipboard-indicator.patch](clipboard-indicator.patch) skips content carrying the password manager MIME hint before requesting its bytes and checks again on receipt. It affects any app supplying that hint. This patch is for the extension source, separate from the KeeRust Flatpak. It does not remove old clips, install software or change running GNOME Shell code. Local modifications may be lost on extension updates. See the [upstream MIT license](CLIPBOARD-INDICATOR-LICENSE.rst).

### Patch Clipboard Indicator on GNOME

Patch the copy installed for your user, not the system copy. Run this from the root of the KeeRust checkout in your GNOME session. No `sudo` is needed. The patch was prepared against the upstream revision linked above. If `git apply --check` fails, leave your installed copy alone and use **Private Mode** instead.

```sh
(
  set -eu
  uuid=clipboard-indicator@tudmotu.com
  ext="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/$uuid"
  patch="$PWD/integrations/clipboard-indicator.patch"
  test -f "$ext/extension.js"
  cd "$ext"
  git apply --check "$patch"
  backup=$(mktemp "$HOME/clipboard-indicator-extension.js.XXXXXX")
  cp extension.js "$backup"
  printf 'Backup: %s\n' "$backup"
  gnome-extensions disable "$uuid"
  git apply "$patch"
)
```

| Next step | What to do |
|---|---|
| **Reload** | Log out and back in on Wayland, then enable Clipboard Indicator in the Extensions app or with `gnome-extensions enable clipboard-indicator@tudmotu.com`. |
| **Verify** | With Private Mode off, confirm ordinary text appears in history and a harmless value copied from a KeeRust entry does not. Check both before relying on the patch. |
| **Roll back** | Disable the extension, restore the printed backup over `extension.js` in the same user extension directory, then log out, back in and re-enable it. |
| **After an update** | Recheck behavior. Updates can replace the patched file. Do not restore an older `extension.js` over a newer release; check whether the patch applies to the new version. |

### Test against the upstream source

To reproduce the source test from KeeRust’s root in a disposable checkout, run

```sh
work=$(mktemp -d)
git clone https://github.com/Tudmotu/gnome-shell-extension-clipboard-indicator "$work"
git -C "$work" checkout --detach 4fc7beaa80bd8ce272a77d9e99a8964aa5ff2957
git -C "$work" apply --check "$PWD/integrations/clipboard-indicator.patch"
git -C "$work" apply "$PWD/integrations/clipboard-indicator.patch"
node --input-type=module --check < "$work/extension.js"
node tests/indicator.mjs "$work/extension.js"
```

The test uses a simulated selection and the patched clipboard reader. Live validation requires GNOME Shell. Use disposable data to check that ordinary text still enters history, marked text stays out, and an unrelated replacement survives the timeout while another app has focus.

## IntentAIOps SSH keys

[IntentAIOps](https://intentaiops.top/) is a separate app that stores SSH host profiles in an encrypted vault. KeeRust reads those profiles without modifying the IntentAIOps vault. The integration makes it easier to connect to a saved host over SSH or start a local SOCKS tunnel. OpenSSH runs on the host, not inside the KeeRust sandbox.

On your first key-based connection, select **Install SSH receiver** when KeeRust asks. This installs the bundled receiver into `~/.local/share/keerust/ssh` without running a terminal command. The Flatpak has write access to that directory for this installation. KeeRust and the host launch command both check the receiver against the SHA-256 pinned in KeeRust. Hiding IntentAIOps in Settings blocks new IntentAIOps launches from KeeRust.

The host needs OpenSSH at `/usr/bin/ssh`. Open a KeeRust database, choose **Tools → IntentAIOps (SSH Connection)** and select a host with a private key stored in IntentAIOps. Choose **Type SSH command**, switch to your host terminal and press Enter there. OpenSSH prompts for the passphrase if the private key is encrypted.

KeeRust shares a sealed anonymous file descriptor over a temporary Unix socket in the shared `~/.local/share/keerust/ssh` directory. The socket accepts a single transfer protected by a random token and expires after 45 seconds. The command in shell history can contain the expired token and the address. It contains no private key or passphrase. Use this feature only in a trusted local login session. The receiver keeps its key descriptor open for OpenSSH until SSH exits or 120 seconds elapse. Memory-backed pages can be swapped depending on the host configuration.


To start a SOCKS tunnel, select a host, set **Local SOCKS port** and choose **Type SOCKS command**. KeeRust types an OpenSSH command that listens on `127.0.0.1`. Run it in your host terminal and configure your client to use SOCKS5 on that address and port. The tunnel stays attached to the terminal. Press Ctrl+C there to stop it.

### Restrict the SSH directory

**Hide IntentAIOps from Tools** does not change the sandbox's filesystem permissions. To remove KeeRust's access to its dedicated SSH directory, quit KeeRust and run the first command below. To restore access, use the second command. Neither command deletes the receiver or stops existing host SSH processes.

| Action | Command |
|---|---|
| Remove access | `flatpak override --user --nofilesystem='~/.local/share/keerust/ssh' me.hda.KeeRust` |
| Restore access | `flatpak override --user --filesystem='~/.local/share/keerust/ssh:create' me.hda.KeeRust` |

Check the user override with `flatpak override --user --show me.hda.KeeRust`. Restart KeeRust after changing either setting.
