import { APP } from '../data/release.js'
import { to } from '../links.js'

export function Compare () {
  return (
    <article>
      <h1>Compare apps</h1>
      <p class='page-intro'>
        KeeRust is inspired by KeePassX and gpg4usb. It is not a drop-in replacement for
        KeePassXC. Choose the tool that fits your desktop and format needs.
      </p>

      <h2>KeePassX vs KeePassXC vs KeeRust</h2>
      <table>
        <thead>
          <tr>
            <th />
            <th>KeePassX 2.x</th>
            <th>KeePassXC</th>
            <th>KeeRust</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Best fit</td>
            <td>Opening or migrating a legacy vault</td>
            <td>Cross-platform access and the KeePass ecosystem</td>
            <td>GNOME Wayland, indexed vaults, OpenPGP and SSH</td>
          </tr>
          <tr>
            <td>Project</td>
            <td>Archived C++/Qt app</td>
            <td>Maintained C++/Qt fork for Linux, macOS and Windows</td>
            <td>Rust core and native GTK desktop for Linux</td>
          </tr>
          <tr>
            <td>Vault format</td>
            <td>Legacy KDBX</td>
            <td>KDBX 3.1 and 4.x</td>
            <td>RQDBX for new vaults; selected KDBX profiles</td>
          </tr>
          <tr>
            <td>Desktop tools</td>
            <td>Traditional desktop Auto-Type</td>
            <td>Browser extension, TOTP, SSH agent</td>
            <td>
              Portal Auto-Type and clipboard, GPG Master, IntentAIOps (SSH Connection)
            </td>
          </tr>
        </tbody>
      </table>

      <div class='notice'>
        <strong>Sharing a vault?</strong> Keep it in a KDBX profile both apps support. KeeRust
        does not offer KeePassXC-Browser integration, and its IntentAIOps tool is not a system
        SSH agent.
      </div>

      <h2>Coming from KeePassX</h2>
      <p>
        <strong>Tools {'>'} Import KeePassX settings</strong> can read{' '}
        <code>~/.config/keepassx/keepassx2.ini</code> for toolbar visibility and supported
        clipboard and idle-lock timers. It does not import recent vault or key-file paths.
      </p>

      <h2>Database compatibility</h2>
      <table>
        <thead>
          <tr>
            <th>Format</th>
            <th>What KeeRust can do</th>
            <th>Where else it works</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>RQDBX 1.0</strong></td>
            <td>Create, open and edit. Requires the matching <code>.rqkey</code>.</td>
            <td>KeeRust only.</td>
          </tr>
          <tr>
            <td><strong>KDBX 4.1</strong></td>
            <td>Open and edit supported profiles. Saves stay in KDBX 4.1.</td>
            <td>KeePassXC and other clients that support the profile.</td>
          </tr>
          <tr>
            <td><strong>KDBX 4.0</strong></td>
            <td>Open and edit supported profiles. Saves stay in KDBX 4.0.</td>
            <td>KeePassXC and other compatible clients.</td>
          </tr>
          <tr>
            <td><strong>KDBX 3.1</strong></td>
            <td>
              Open and edit supported legacy profiles. Saves stay in KDBX 3.1 but may change
              encryption and compression settings.
            </td>
            <td>KeePassX 2.x, KeePassXC and other compatible clients.</td>
          </tr>
          <tr>
            <td><strong>KDBX 3.0</strong></td>
            <td>Open supported legacy profiles. Saving edits writes KDBX 3.1.</td>
            <td>Compatible KeePass clients.</td>
          </tr>
          <tr>
            <td><strong>KDBX 2.x</strong></td>
            <td>Open supported legacy profiles. Saving edits writes KDBX 3.1.</td>
            <td>Older KeePass clients; KeePassXC can open and upgrade these files.</td>
          </tr>
          <tr>
            <td><strong>KDB 1.x</strong></td>
            <td>Import into a new RQDBX vault. Groups are flattened; no KDB writer.</td>
            <td>KeePass 1.x; KeePassXC can import KDB into KDBX.</td>
          </tr>
        </tbody>
      </table>
      <p>
        More detail on formats and crypto is on the{' '}
        <a href={to('/formats/')}>Formats</a> page. Source:{' '}
        <a href={APP.repo}>GitHub</a>.
      </p>
    </article>
  )
}
