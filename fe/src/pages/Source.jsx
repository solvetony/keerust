import { APP } from '../data/release.js'
import { to } from '../links.js'

export function Source () {
  return (
    <article>
      <h1>Source, license and security</h1>

      <h2>Repository</h2>
      <p>
        <a href={APP.repo}>{APP.repo}</a>
      </p>
      <ul>
        <li>Default branch: <code>main</code></li>
        <li>Author: {APP.author}</li>
        <li>
          Docs in-tree:{' '}
          <code>README.md</code>, <code>DEVELOPMENT.md</code>,{' '}
          <code>CONTRIBUTING.md</code>, <code>KDBX_4_1_VS_RQDBX_1_0.md</code>
        </li>
      </ul>

      <h2>License</h2>
      <p>{APP.license}</p>
      <p>
        See <code>COPYING</code>, <code>LICENSE.GPL-2</code> and{' '}
        <code>LICENSE.GPL-3</code> in the repository. Icon and dependency notices ship with the
        app (<code>keerust --licenses</code>).
      </p>

      <h2>Releases and checksums</h2>
      <p>
        Official artifacts are published on{' '}
        <a href={APP.releases}>GitHub Releases</a>:{' '}
        <code>KeeRust-x86_64.flatpak</code>, <code>SHA256SUMS</code> and{' '}
        <code>keerust-ssh-receiver</code>.
      </p>
      <p>
        Packaging script:{' '}
        <a href={`${APP.repo}/blob/main/scripts/package-linux.sh`}>
          scripts/package-linux.sh
        </a>{' '}
        (run via <code>./build.sh</code>). It runs release checks, builds the Flatpak and writes{' '}
        <code>dist/SHA256SUMS</code>.
      </p>

      <h2>Security</h2>
      <ul>
        <li>Checksums verify file integrity, not who published the files.</li>
        <li>RQDBX has not had an independent cryptographic review.</li>
        <li>
          Report issues via{' '}
          <a href={`${APP.repo}/security`}>GitHub Security Advisories</a> when available, or the
          repository issue tracker for non-sensitive bugs.
        </li>
        <li>
          Keep <code>.rqkey</code> backups offline and separate from vault files. Do not commit
          vaults or keys.
        </li>
      </ul>

      <h2>Development</h2>
      <p>
        Desktop build requires GTK 3 and related development packages. From the repository:
      </p>
      <pre><code>cargo run --release --locked --features desktop</code></pre>
      <p>
        Full packaging (recommended before release) uses{' '}
        <code>./build.sh</code>, which must stay green: format, Clippy, tests, Flatpak export
        and checksum generation. See{' '}
        <a href={`${APP.repo}/blob/main/DEVELOPMENT.md`}>DEVELOPMENT.md</a>.
      </p>

      <h2>This website</h2>
      <p>
        The site in <code>fe/</code> is a Preact + StandardJS + pnpm frontend. Install with{' '}
        <code>pnpm i</code> inside <code>fe/</code>.
      </p>
      <ul>
        <li>
          <a href={to('/llms.txt')}>llms.txt</a>: short summary for LLM / agent clients
        </li>
        <li>
          <a href={to('/llms-full.txt')}>llms-full.txt</a>: longer extract
        </li>
      </ul>

      <h2>Credits</h2>
      <p>
        Inspired by KeePassX and gpg4usb. Some UI icons derive from KeePassXC (Apache-2.0 /
        MIT / CC0). The red K key logo is an original generated logo.
      </p>
    </article>
  )
}
