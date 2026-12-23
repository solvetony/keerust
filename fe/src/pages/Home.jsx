import { APP } from '../data/release.js'
import { to } from '../links.js'
import { CodeBlock } from '../components/CodeBlock.jsx'
import { Screenshot } from '../components/Screenshot.jsx'

export function Home () {
  return (
    <article>
      <h1>KeeRust</h1>
      <p class='lede'>
        KeeRust is a local password manager for <strong>Linux with GNOME on Wayland</strong>,
        inspired by <a href='https://www.keepassx.org/'>KeePassX</a> and{' '}
        <a href='https://gpg4usb.org/'>gpg4usb</a>. It combines a familiar vault interface with
        the <strong>RQDBX</strong> format and tools for <strong>OpenPGP</strong> and{' '}
        <strong>SSH</strong>.
      </p>
      <div class='btn-row'>
        <a class='btn' href={to('/install/')}>Install and verify</a>
        <a class='btn btn-secondary' href={APP.releases}>Download release</a>
      </div>
      <p class='muted small'>
        Version {APP.version} · {APP.platform}
      </p>

      <h2>What's new compared with KeePassX</h2>
      <table>
        <thead>
          <tr>
            <th>What's new</th>
            <th>Why it matters</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <strong>Indexed RQDBX vaults</strong>
            </td>
            <td>
              Open an entry directly rather than scanning an encrypted stream. A direct edit
              rotates that entry's key without rewriting other entry records.
            </td>
          </tr>
          <tr>
            <td>
              <strong>Rust vault core</strong>
            </td>
            <td>
              Safe Rust checks ownership and borrowing at compile time, helping prevent errors
              such as use-after-free in that code. This does not replace a security review.
            </td>
          </tr>
          <tr>
            <td>
              <strong>GNOME Wayland integration</strong>
            </td>
            <td>
              Desktop portals provide Auto-Type, clipboard and YubiKey access without requiring
              an X11 session.
            </td>
          </tr>
        </tbody>
      </table>

      <h2>Install in three steps</h2>
      <ol>
        <li>
          Download <code>KeeRust-x86_64.flatpak</code> and <code>SHA256SUMS</code> from the{' '}
          <a href={APP.releases}>release page</a>.
        </li>
        <li>
          Verify the bundle with <code>sha256sum -c SHA256SUMS</code>.
        </li>
        <li>
          Install and run the Flatpak.
        </li>
      </ol>
      <CodeBlock>{`sha256sum -c SHA256SUMS &&
  flatpak install --user ./KeeRust-x86_64.flatpak &&
  flatpak run ${APP.appId}`}
      </CodeBlock>
      <p>
        Full steps, caveats and first-run tips are on the <a href={to('/install/')}>Install</a> page.
      </p>

      <h2>At a glance</h2>
      <div class='cols-2'>
        <div>
          <h3>Vault and formats</h3>
          <ul>
            <li>
              Create and edit <strong>RQDBX 1.0</strong> vaults (with a matching{' '}
              <code>.rqkey</code>)
            </li>
            <li>Open and edit selected <strong>KDBX 4.1 / 4.0 / 3.1</strong> profiles</li>
            <li>Import legacy KDB 1.x into a new RQDBX vault</li>
          </ul>
        </div>
        <div>
          <h3>Desktop and tools</h3>
          <ul>
            <li>Portal Auto-Type and timed clipboard on GNOME Wayland</li>
            <li>YubiKey challenge-response unlock factors</li>
            <li>GPG Master for OpenPGP and IntentAIOps SSH helpers</li>
          </ul>
        </div>
      </div>

      <div class='notice'>
        <strong>Not a drop-in KeePassXC replacement.</strong> Sharing a vault with another
        KeePass client? Keep it in a KDBX profile both apps support. KeeRust does not offer
        KeePassXC-Browser integration.
      </div>

      <h2 id='screenshots'>Screenshots</h2>
      <p class='muted small'>Click a picture to enlarge it.</p>
      <div class='shot-grid'>
        <Screenshot
          id='shot-main'
          thumb='/keerust/keerust-thumb.png'
          full='/keerust/keerust.png'
          alt='KeeRust main vault window'
          caption='KeeRust vault'
        />
        <Screenshot
          id='shot-settings'
          thumb='/keerust/keerust_settings-thumb.png'
          full='/keerust/keerust_settings.png'
          alt='KeeRust settings window'
          caption='Settings'
        />
        <Screenshot
          id='shot-gpg-master-home'
          thumb='/keerust/gpg_master-thumb.png'
          full='/keerust/gpg_master.png'
          alt='GPG Master window in KeeRust'
          caption='GPG Master'
        />
        <Screenshot
          id='shot-ssh-home'
          thumb='/keerust/ssh_connection-thumb.jpg'
          full='/keerust/ssh_connection.jpg'
          alt='SSH Connection dialog in KeeRust'
          caption='SSH Connection'
        />
        <Screenshot
          id='shot-rqkey-hide-home'
          thumb='/keerust/RqkeyHide-thumb.png'
          full='/keerust/RqkeyHide.png'
          alt='RQKey Hide dialog in KeeRust'
          caption='RQKey Hide'
        />
      </div>

      <p>
        Read more in <a href={to('/features/')}>Features</a>, <a href={to('/compare/')}>Compare</a>, or{' '}
        <a href={APP.repo}>the source on GitHub</a>.
      </p>
    </article>
  )
}
