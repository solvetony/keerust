import { APP } from '../data/release.js'
import { to } from '../links.js'
import { CodeBlock } from '../components/CodeBlock.jsx'
import { VerifyBlock } from '../components/VerifyBlock.jsx'

export function Install () {
  return (
    <article>
      <h1>Install and verify</h1>
      <p class='page-intro'>
        KeeRust is packaged as a Flatpak for the intended setup:{' '}
        <strong>x86-64 Linux, GNOME 50 on Wayland, and Flatpak 1.16+</strong>. Ubuntu with GNOME
        is the reference desktop. You can also build the Rust binary from source (see{' '}
        <a href='#rust-binary'>Rust binary</a>).
      </p>

      <h2>Requirements</h2>
      <ul>
        <li>x86-64 Linux with GNOME on Wayland</li>
        <li>Flatpak 1.16 or newer</li>
        <li>
          GNOME Platform 50 runtime (<code>org.gnome.Platform/x86_64/50</code>). Installation may
          download it from Flathub.
        </li>
      </ul>
      <p class='muted small'>
        No NVIDIA GPU or GNOME Shell extension is required. Other desktop environments may not
        provide the same portal features (file chooser, clipboard, simulated keyboard, USB
        approval).
      </p>

      <h2 id='download'>Download</h2>
      <p>
        Get the files from the GitHub release page:{' '}
        <a href={APP.releases}>{APP.releases}</a>
      </p>
      <ul>
        <li>
          <code>KeeRust-x86_64.flatpak</code>: the installable bundle
        </li>
        <li>
          <code>SHA256SUMS</code>: published checksum list for that release
        </li>
        <li>
          <code>KeeRust-x86_64.flatpak.asc</code>: detached OpenPGP signature (optional)
        </li>
        <li>
          <code>keerust-ssh-receiver</code>: optional SSH helper binary
        </li>
      </ul>

      <VerifyBlock />

      <h2 id='gpg-verify'>Verify the Flatpak with GPG</h2>
      <p>
        SHA-256 checks integrity of the bytes you downloaded. An OpenPGP signature checks that
        those bytes were signed with a specific key. Use both.
      </p>
      <p>
        The project public key is published here:{' '}
        <a href={to('/keerust/public-key.asc')}>
          <code>keerust/public-key.asc</code>
        </a>
        . Always compare its fingerprint through a channel you trust before you rely on it.
      </p>
      <h3 id='key-fingerprint'>Public key fingerprint</h3>
      <table>
        <thead>
          <tr>
            <th>Field</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>User ID</td>
            <td>
              <code>admin@hda.me</code>
            </td>
          </tr>
          <tr>
            <td>OpenPGP v6 fingerprint (SHA-256)</td>
            <td class='hash'>
              e72cd6418c9655c7957a6fb9347ccec39c90521a68e848cc5376c18482f9696b
            </td>
          </tr>
        </tbody>
      </table>
      <p class='muted small'>
        This is the fingerprint <code>rsop verify</code> prints on a good check (both fields in
        its status line are this key fingerprint). Compare it before trusting a signature. Stock{' '}
        <code>gpg --show-keys</code> may reject this file because it is a hybrid/PQC OpenPGP v6
        key (<code>packet(6) with unknown version 6</code>).
      </p>
      <h3>1. Import the public key</h3>
      <CodeBlock>gpg --import public-key.asc</CodeBlock>
      <h3>2. Verify the detached signature</h3>
      <p>
        Put the bundle and <code>KeeRust-x86_64.flatpak.asc</code> in the same folder, then:
      </p>
      <CodeBlock>gpg --verify KeeRust-x86_64.flatpak.asc KeeRust-x86_64.flatpak</CodeBlock>
      <p class='muted small'>
        The same steps apply to <code>keerust-ssh-receiver.asc</code> and{' '}
        <code>keerust-ssh-receiver</code>.
      </p>
      <div class='notice'>
        <strong>Hybrid (post-quantum) OpenPGP signatures.</strong> KeeRust signs and verifies
        with the Rust <code>pgp</code> crate configured in <code>Cargo.toml</code> as:
        <CodeBlock>{'pgp={version="0.23",features=["pqc"]}'}</CodeBlock>
        Release signatures may use hybrid algorithms (for example ML-DSA-87 + Ed448). Stock
        GnuPG without hybrid OpenPGP support can report that it cannot verify such a signature.
        In that case use <strong>Tools {'>'} GPG Master</strong> in KeeRust (
        <strong>Verify file...</strong>), or sign with a classical key if you need interoperable
        detached signatures for third-party GnuPG.
      </div>

      <h3>Verify with a Rust OpenPGP CLI (rsop)</h3>
      <p>
        Stock GnuPG may not understand hybrid post-quantum signatures. The easiest CLI that
        shares the same Rust OpenPGP stack as KeeRust is{' '}
        <a href='https://crates.io/crates/rsop'>rsop</a> (built on rPGP /{' '}
        <code>pgp</code> with the <code>pqc</code> feature).
      </p>
      <p>
        You need <a href='https://rustup.rs/'>Rust</a> (<code>cargo</code>) on your PATH.
        Then install the binary:
      </p>
      <CodeBlock>cargo install rsop</CodeBlock>
      <p class='muted small'>
        That builds <code>rsop</code> with its default features, including <code>pqc</code>
        (the same idea as the <code>pgp</code> crate settings in KeeRust's{' '}
        <code>Cargo.toml</code>). Arch Linux may also package <code>rsop</code>.
      </p>
      <p>
        With the public key, signature and bundle in one folder. <code>rsop</code> reads the
        signed <strong>data on stdin</strong> (not as another path argument):
      </p>
      <CodeBlock>{'rsop verify KeeRust-x86_64.flatpak.asc public-key.asc < KeeRust-x86_64.flatpak'}</CodeBlock>
      <p>
        A good verification prints a timestamped status line and exits 0. That line includes the
        signing key fingerprint (see{' '}
        <a href='#key-fingerprint'>Public key fingerprint</a> above). Repeat for the SSH
        receiver if you use it:
      </p>
      <CodeBlock>{'rsop verify keerust-ssh-receiver.asc public-key.asc < keerust-ssh-receiver'}</CodeBlock>
      <p class='muted small'>
        Wrong order or omitting the redirect (for example treating the bundle as another file
        argument) fails with messages such as <code>Unspecified failure</code> or{' '}
        <code>No acceptable signatures found</code>.
      </p>
      <p class='muted small'>
        Only install <code>rsop</code> from a source you trust (crates.io or your distro). For a
        verify-only helper you can build the <code>rsopv</code> subset:
      </p>
      <CodeBlock>cargo install rsop --no-default-features --features cliv --bin rsopv</CodeBlock>

      <h3>Verify in GPG Master (optional)</h3>
      <ol>
        <li>
          Open an unlocked vault, then <strong>Tools {'>'} GPG Master</strong>.
        </li>
        <li>
          Import the signer's public key if needed and confirm its fingerprint.
        </li>
        <li>
          Check that key, choose <strong>Verify file...</strong>, and select{' '}
          <code>KeeRust-x86_64.flatpak.asc</code> in the same folder as the bundle.
        </li>
      </ol>

      <h2 id='install'>Install and run (Flatpak)</h2>
      <p>From the directory containing the release bundle and its published checksum:</p>
      <CodeBlock>{`sha256sum -c SHA256SUMS &&
  flatpak install --user ./KeeRust-x86_64.flatpak &&
  flatpak run ${APP.appId}`}
      </CodeBlock>
      <p>
        After installation you can also launch <strong>KeeRust</strong> from GNOME Activities.
        You can inspect sandbox grants with:
      </p>
      <CodeBlock>{`flatpak info --show-permissions ${APP.appId}`}</CodeBlock>

      <h2 id='rust-binary'>Rust binary</h2>
      <p>
        The desktop app is a Rust binary named <code>keerust</code>. The recommended install
        path is the Flatpak above. To build the binary yourself (for development or a custom
        package):
      </p>
      <h3>Build dependencies</h3>
      <ul>
        <li>Rust toolchain (edition 2024; see <code>Cargo.toml</code>)</li>
        <li>
          GTK 3 runtime and development files, GdkPixbuf SVG loader, GLib/GIO development files
        </li>
        <li>
          <code>libykpers-1-dev</code>, <code>libusb-1.0-0-dev</code>, <code>pkg-config</code>,
          and a C compiler
        </li>
        <li>SQLite is bundled with the <code>rusqlite</code> feature set used by the crate</li>
      </ul>
      <h3>Build and run the desktop binary</h3>
      <CodeBlock>cargo run --release --locked --features desktop</CodeBlock>
      <h3>Release build</h3>
      <CodeBlock>{`cargo build --release --locked --features desktop
./target/release/keerust --desktop`}
      </CodeBlock>
      <h3>SSH receiver binary</h3>
      <p>
        The optional SSH helper is a separate Rust binary, <code>keerust-ssh-receiver</code>:
      </p>
      <CodeBlock>cargo build --release --locked --no-default-features --bin keerust-ssh-receiver</CodeBlock>
      <p class='muted small'>
        The packaged Flatpak embeds that receiver and pins its SHA-256. A plain desktop build
        without the release packaging resources cannot install the receiver. Full packaging:{' '}
        <code>./build.sh</code> (runs <code>scripts/package-linux.sh</code>). See{' '}
        <a href={`${APP.repo}/blob/main/DEVELOPMENT.md`}>DEVELOPMENT.md</a>.
      </p>

      <h2>First steps</h2>
      <ol>
        <li>
          Open an existing vault with <code>Ctrl+O</code>, or choose{' '}
          <strong>Database {'>'} New database</strong> to create an RQDBX vault. Enter a name
          without an extension, such as <code>Personal</code>. KeeRust creates{' '}
          <code>Personal</code> and <code>Personal.rqkey</code>.
        </li>
        <li>
          Back up both files, keeping the <code>.rqkey</code> separate from the vault.
        </li>
        <li>
          Right-click an entry to edit it, copy a field or start Auto-Type. Changes save
          immediately. <code>Ctrl+F</code> searches and <code>Ctrl+L</code> locks all open
          databases.
        </li>
      </ol>

      <h2>Optional GNOME tweaks</h2>
      <h3>Memory locking</h3>
      <p>
        If you see <strong>Partial swap protection</strong>, open it or go to{' '}
        <strong>Help {'>'} Flatpak and memory protection</strong>. The dialog shows the
        effective limit and, if it is low, the Ubuntu steps to raise it to{' '}
        <strong>512 MiB</strong>. This helps keep more sensitive buffers out of swap. It is not
        the same as locking the entire process. The change applies to your Linux user account.
        Avoid an unlimited limit on everyday accounts.
      </p>
      <h3>Clipboard history</h3>
      <p>
        Use Clipboard Indicator's <strong>Private Mode</strong> to stop all new history, or patch
        the user-installed extension to skip items marked as secrets. KeeRust's timer cannot
        delete items another app has already stored. See{' '}
        <a href={`${APP.repo}/tree/main/integrations`}>integrations/README.md</a>.
      </p>

      <h2>How checksums are produced</h2>
      <p>Release packaging writes the bundle and checksum list into <code>dist/</code>:</p>
      <CodeBlock>{`sha256sum "$bundle" keerust-ssh-receiver > SHA256SUMS
sha256sum -c SHA256SUMS`}
      </CodeBlock>
      <p>
        This is done by <code>scripts/package-linux.sh</code> (invoked via{' '}
        <code>./build.sh</code>). The same script runs format checks, Clippy, release tests and
        Flatpak export checks before publishing artifacts. Do not treat unofficial checksum
        files as equivalent.
      </p>

      <h2>Verify what you are running</h2>
      <ul>
        <li>Confirm filenames and hashes match the GitHub release you intentionally used.</li>
        <li>
          <code>sha256sum -c SHA256SUMS</code> proves integrity of the files you downloaded. It
          does not prove who published them.
        </li>
        <li>
          Use the detached <code>.asc</code> signature and{' '}
          <a href={to('/keerust/public-key.asc')}>public-key.asc</a> for a signature check (see{' '}
          <a href='#gpg-verify'>Verify the Flatpak with GPG</a>).
        </li>
        <li>
          Prefer release artifacts from{' '}
          <a href={APP.repo}>{APP.repo}</a> rather than unverified mirrors.
        </li>
      </ul>
    </article>
  )
}
