import { to } from '../links.js'

export function Features () {
  return (
    <article>
      <h1>Features</h1>
      <p class='page-intro muted'>
        KeeRust is a local, offline password manager for Linux with GNOME on Wayland. The
        sections below describe the main capabilities as implemented today.
      </p>

      <h2>Vault</h2>
      <ul>
        <li>Groups, entries, usernames, passwords, URLs, notes and attachments</li>
        <li>Right-click actions: edit, copy field, Auto-Type</li>
        <li>Search (<code>Ctrl+F</code>), lock all open databases (<code>Ctrl+L</code>)</li>
        <li>Password generator (configurable; optional symbol omission)</li>
        <li>Import KeePassX settings from <code>~/.config/keepassx/keepassx2.ini</code></li>
      </ul>

      <h2>RQDBX 1.0</h2>
      <ul>
        <li>SQLite container with an encrypted directory and separately encrypted entries</li>
        <li>Direct record open without scanning the whole vault stream</li>
        <li>Direct edit rotates that entry's key; other entries can keep existing ciphertext</li>
        <li>
          Root protected by hybrid public-key pairs:{' '}
          <strong>ML-KEM-1024 + X448</strong> and <strong>ML-DSA-87 + Ed448</strong>
        </li>
        <li>Requires the matching <code>.rqkey</code> in addition to other unlock factors</li>
      </ul>
      <div class='notice'>
        <strong>Backup warning:</strong> Losing every copy of <code>.rqkey</code> makes the
        vault and its backups unrecoverable. The <code>.rqkey</code> is not password-encrypted.
        Keep it separate from the vault file.
      </div>

      <h2>Database compatibility</h2>
      <ul>
        <li>
          <strong>KDBX 4.1 / 4.0</strong>: open and edit supported profiles; saves stay in
          that format
        </li>
        <li>
          <strong>KDBX 3.1</strong>: open and edit supported legacy profiles
        </li>
        <li>
          <strong>KDBX 3.0 / 2.x</strong>: open legacy profiles; saving writes KDBX 3.1
        </li>
        <li>
          <strong>KDB 1.x</strong>: import into a new RQDBX vault (groups flattened; no KDB
          writer)
        </li>
      </ul>
      <p>
        See the <a href={to('/formats/')}>Formats</a> page for algorithms and limits.
      </p>

      <h2>GNOME Wayland integration</h2>
      <ul>
        <li>Auto-Type and clipboard through desktop portals (no X11 session required)</li>
        <li>Global shortcut support where the desktop provides it</li>
        <li>YubiKey USB approval via the portal (filtered enumeration, not blanket USB)</li>
        <li>Optional lock-all when a monitored YubiKey is removed</li>
      </ul>
      <p class='muted small'>
        Auto-Type follows keyboard focus. The portal cannot verify the target window, so a
        focus change can send text to the wrong app. Use <strong>Tools {'>'} Auto-Type test</strong>{' '}
        to check typing in a blank editor.
      </p>

      <h2>Security and privacy defaults</h2>
      <ul>
        <li>Timed clipboard ownership (default 10 seconds)</li>
        <li>Idle lock default 5 minutes; revealed passwords hide after 15 seconds</li>
        <li>Maximum session cap (settable to 0 to disable the cap, not idle lock)</li>
        <li>File size limits per format (default 100 MB, adjustable 1–256 MB)</li>
        <li>
          Flatpak bundle does <strong>not</strong> request network access or broad home-directory
          access
        </li>
        <li>Memory-lock guidance toward 512 MiB hard limit (helps keep buffers out of swap)</li>
      </ul>

      <h2>OpenPGP and SSH</h2>
      <ul>
        <li>
          <strong>GPG Master</strong>: manage OpenPGP keys in an unlocked vault; encrypt,
          decrypt, sign and verify without a separate GnuPG installation
        </li>
        <li>
          <strong>IntentAIOps (SSH Connection)</strong>: read saved host profiles and help
          connect over SSH or start a local SOCKS tunnel
        </li>
      </ul>
      <p>
        Details: <a href={to('/openpgp-ssh/')}>OpenPGP and SSH</a>.
      </p>

      <h2>Why this stack</h2>
      <table>
        <thead>
          <tr>
            <th>Component</th>
            <th>Why it is used</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Rust</td>
            <td>
              Ownership and type checking help manage buffers and worker lifetimes in code that
              handles credentials.
            </td>
          </tr>
          <tr>
            <td>GTK 3</td>
            <td>Native Linux window and dialogs without Qt; portals on GNOME Wayland.</td>
          </tr>
          <tr>
            <td>SQLite via rusqlite</td>
            <td>Indexed lookups and transactions for RQDBX. SQLite is not the encryption layer.</td>
          </tr>
          <tr>
            <td>Flatpak</td>
            <td>Consistent GNOME runtime; limits access by default.</td>
          </tr>
          <tr>
            <td>rPGP</td>
            <td>Powers GPG Master and RQDBX root protection without a separate GnuPG binary.</td>
          </tr>
        </tbody>
      </table>
    </article>
  )
}
