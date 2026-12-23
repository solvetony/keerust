import { APP } from '../data/release.js'
import { to } from '../links.js'
import { Screenshot } from '../components/Screenshot.jsx'

export function Tools () {
  return (
    <article>
      <h1>Tools</h1>
      <p class='page-intro'>
        KeeRust desktop tools: <strong>GPG Master</strong> (OpenPGP),{' '}
        <strong>IntentAIOps (SSH Connection)</strong>, and <strong>RQKey Hide</strong>. Each can
        be hidden from the Tools menu in Settings.
      </p>

      <h2 id='openpgp'>OpenPGP</h2>
      <p>
        <strong>GPG Master</strong> manages OpenPGP keys and messages. It does not use a system
        GnuPG installation or keyring (powered by rPGP).
      </p>
      <table>
        <thead>
          <tr>
            <th>What it does</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Manage OpenPGP keys in an unlocked vault</td>
            <td>Import, generate, and change key passwords while the vault is open.</td>
          </tr>
          <tr>
            <td>Encrypt, decrypt, sign and verify messages</td>
            <td>
              <strong>Require post-quantum encryption</strong> is on by default. Turn it off to
              encrypt for recipients with classical OpenPGP keys.
            </td>
          </tr>
          <tr>
            <td>Does not change vault encryption</td>
            <td>GPG Master options apply to OpenPGP operations, not the RQDBX/KDBX files.</td>
          </tr>
        </tbody>
      </table>

      <h3 id='keys-in-vault'>PGP keys live inside the KeeRust database</h3>
      <p>
        OpenPGP material is stored as fields on ordinary KeeRust entries in the unlocked vault:
      </p>
      <ul>
        <li>
          <code>OpenPGP Public Key</code>: public key on the entry
        </li>
        <li>
          <code>OpenPGP Private Key</code>: private key on the entry (treated as a secret; not
          shown in previews)
        </li>
      </ul>
      <p>
        Import or generate keys while the vault is unlocked; KeeRust saves them into that
        database. Back up the vault (and, for RQDBX, the matching <code>.rqkey</code>) the same
        way you back up passwords. Deleting a GPG key entry removes those key fields from the
        database. Hiding GPG Master does not delete keys (see{' '}
        <a href='#hide-tools'>Hide tools</a>).
      </p>
      <div class='notice'>
        <strong>Separate from RQDBX root keys.</strong> RQDBX also uses an OpenPGP-style hybrid
        key in the external <code>.rqkey</code> file to protect the vault root. That is not the
        same as GPG Master keys stored as entry fields. See{' '}
        <a href={to('/formats/')}>Formats</a>.
      </div>
      <Screenshot
        id='shot-gpg-master'
        thumb='/keerust/gpg_master-thumb.png'
        full='/keerust/gpg_master.png'
        alt='GPG Master window in KeeRust'
        caption='GPG Master: click the image to enlarge'
      />

      <h2 id='intentaiops'>IntentAIOps</h2>
      <p>
        <strong>IntentAIOps (SSH Connection)</strong> reads saved host profiles from the
        encrypted vault to help you connect over SSH or start a local SOCKS tunnel through your
        system SSH client.
      </p>
      <p>
        <a href='https://intentaiops.top/'>IntentAIOps</a> itself turns natural-language tasks
        for Linux, FreeBSD, macOS, Windows and Kubernetes into plans you review and approve
        before execution. KeeRust <strong>does not run IntentAIOps tasks</strong>. It only
        supplies connection helpers from the vault.
      </p>
      <ul>
        <li>
          On first key-based connection, select <strong>Install SSH receiver</strong> when
          KeeRust asks. This installs the bundled receiver into{' '}
          <code>~/.local/share/keerust/ssh</code>.
        </li>
        <li>
          KeeRust and the host launch command check the receiver against the SHA-256 pinned in
          KeeRust.
        </li>
        <li>
          Host OpenSSH (<code>/usr/bin/ssh</code>) is used on the host; the receiver is optional
          for key-based connections.
        </li>
      </ul>
      <p>
        See the{' '}
        <a href={`${APP.repo}/tree/main/integrations`}>SSH integration guide</a> in the
        repository.
      </p>
      <Screenshot
        id='shot-ssh-connection'
        thumb='/keerust/ssh_connection-thumb.jpg'
        full='/keerust/ssh_connection.jpg'
        alt='SSH Connection dialog in KeeRust'
        caption='SSH Connection: click the image to enlarge'
      />

      <h2 id='rqkey-hide'>RQKey Hide</h2>
      <p>
        <strong>Tools {'>'} RQKey Hide</strong> stores an <code>.rqkey</code> in the image data
        of a PNG or JPEG copy. To unlock, select that image with <strong>Choose RQKEY</strong>{' '}
        instead of the <code>.rqkey</code> file.
      </p>
      <ol>
        <li>
          Open <strong>Tools {'>'} RQKey Hide</strong>.
        </li>
        <li>
          Choose a PNG, JPG, or JPEG cover image and the matching <code>.rqkey</code>.
        </li>
        <li>
          Pick a folder or save beside the original. The dialog previews the image, checks the
          key format, and shows capacity. KeeRust verifies the copy before saving and never
          overwrites an existing file.
        </li>
      </ol>
      <Screenshot
        id='shot-rqkey-hide'
        thumb='/keerust/RqkeyHide-thumb.png'
        full='/keerust/RqkeyHide.png'
        alt='RQKey Hide dialog in KeeRust'
        caption='RQKey Hide: click the image to enlarge'
      />
      <div class='notice'>
        <strong>This is not encryption.</strong> The key is carried by low-order PNG pixel bits
        or JPEG frequency coefficients. Someone with the image can extract the key. Resizing,
        editing, or JPEG recompression can destroy it. Keep a separate protected{' '}
        <code>.rqkey</code> backup. <strong>Verify image</strong> checks a copy without
        exporting the key. See also{' '}
        <a href={to('/formats/#rqkey-hide')}>Formats</a>.
      </div>

      <h2 id='hide-tools'>Hide tools</h2>
      <p>
        All shortcuts live under <strong>Tools {'>'} Settings {'>'} Tools</strong>. Each has its
        own checkbox. Turning one off does not affect the others. None of these options delete
        vault data.
      </p>

      <h3 id='hide-gpg-master'>Hide GPG Master</h3>
      <ol>
        <li>
          Open <strong>Tools</strong> {'>'} <strong>Settings</strong>.
        </li>
        <li>
          Go to the <strong>Tools</strong> tab.
        </li>
        <li>
          Check <strong>Hide GPG Master from Tools</strong>.
        </li>
      </ol>
      <table>
        <thead>
          <tr>
            <th>What changes</th>
            <th>What stays the same</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              The <strong>GPG Master</strong> menu shortcut is hidden. You cannot open the
              manage/encrypt/sign tool from that menu item.
            </td>
            <td>
              Vault access is unchanged. You can still open GPG key entries in the database.
            </td>
          </tr>
          <tr>
            <td>Encrypt/sign workflows from GPG Master are not offered from Tools.</td>
            <td>
              Stored <code>OpenPGP Public Key</code> and <code>OpenPGP Private Key</code>{' '}
              fields are <strong>not</strong> deleted. IntentAIOps and RQKey Hide are unaffected.
            </td>
          </tr>
        </tbody>
      </table>
      <p class='muted small'>
        The checkbox label is exactly <strong>Hide GPG Master from Tools</strong>. It only hides
        the shortcut. To use GPG Master again, clear the checkbox.
      </p>

      <h3 id='turn-off-intentaiops'>Turn off IntentAIOps</h3>
      <ol>
        <li>
          Open <strong>Tools</strong> {'>'} <strong>Settings</strong>.
        </li>
        <li>
          Go to the <strong>Tools</strong> tab.
        </li>
        <li>
          Check <strong>Hide IntentAIOps from Tools</strong>.
        </li>
      </ol>
      <table>
        <thead>
          <tr>
            <th>What changes</th>
            <th>What stays the same</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              The menu item disappears. New IntentAIOps launches from KeeRust are blocked.
              Permissions shows the SSH receiver as <strong>Hidden</strong>.
            </td>
            <td>
              Vault access, normal Auto-Type, GPG Master, RQKey Hide and YubiKey access are
              unaffected.
            </td>
          </tr>
          <tr>
            <td>KeeRust no longer starts new SSH or SOCKS actions through this tool.</td>
            <td>
              Existing connections keep running. Saved profiles, the installed receiver and the
              Flatpak filesystem grant are not removed.
            </td>
          </tr>
        </tbody>
      </table>
      <p class='muted small'>
        To revoke the Flatpak grant as well, see{' '}
        <a href={`${APP.repo}/tree/main/integrations`}>Restrict the SSH directory</a> in the
        integrations guide.
      </p>

      <h3 id='hide-rqkey-hide'>Hide RQKey Hide</h3>
      <ol>
        <li>
          Open <strong>Tools</strong> {'>'} <strong>Settings</strong>.
        </li>
        <li>
          Go to the <strong>Tools</strong> tab.
        </li>
        <li>
          Check <strong>Hide RQKey Hide from Tools</strong>.
        </li>
      </ol>
      <table>
        <thead>
          <tr>
            <th>What changes</th>
            <th>What stays the same</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              The <strong>RQKey Hide</strong> menu shortcut is hidden. You cannot open that
              dialog from Tools.
            </td>
            <td>
              Existing image copies still unlock with <strong>Choose RQKEY</strong>.{' '}
              <code>.rqkey</code> backups and vault data are unchanged.
            </td>
          </tr>
          <tr>
            <td>New hides of an <code>.rqkey</code> into a PNG/JPEG are not offered from Tools.</td>
            <td>
              GPG Master and IntentAIOps are unaffected. Clear the checkbox to show the tool
              again.
            </td>
          </tr>
        </tbody>
      </table>

      <h3 id='hide-both'>Hide all three</h3>
      <p>
        Check all three boxes on the same <strong>Tools</strong> tab:
      </p>
      <ul>
        <li>
          <strong>Hide GPG Master from Tools</strong>
        </li>
        <li>
          <strong>Hide IntentAIOps from Tools</strong>
        </li>
        <li>
          <strong>Hide RQKey Hide from Tools</strong>
        </li>
      </ul>
      <p>
        None of these options delete vault data. GPG keys stay in the database; SSH host
        profiles and any installed receiver stay as they are; existing RQKey image copies still
        work with <strong>Choose RQKEY</strong>. Clear the checkboxes to show the tools again.
      </p>
    </article>
  )
}
