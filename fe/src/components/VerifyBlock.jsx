import { CodeBlock } from './CodeBlock.jsx'
import { DownloadTable } from './DownloadTable.jsx'
import { APP } from '../data/release.js'
import { to } from '../links.js'

export function VerifyBlock () {
  return (
    <section>
      <h2 id='verify'>Verify SHA-256 before installing</h2>
      <p>
        Download the Flatpak bundle and <code>SHA256SUMS</code> from the same release page
        (<a href={APP.releases}>{APP.releases}</a>). Then, in the directory that contains both
        files:
      </p>
      <CodeBlock>sha256sum -c SHA256SUMS</CodeBlock>
      <p>
        A successful run prints <code>OK</code> for each listed file. If a file does not match,
        do not install it. Re-download from the release page and check again.
      </p>
      <div class='notice'>
        <strong>Important:</strong> The checksum detects corruption, not publisher identity.
        Verify where the bundle and checksum came from. Compare the file list and hashes with
        the published release, not only a mirror or a chat message. For a signature check, also
        see{' '}
        <a href={to('/install/#gpg-verify')}>Verify the Flatpak with GPG</a> and{' '}
        <a href={to('/keerust/public-key.asc')}>public-key.asc</a>.
      </div>
      <h3>Expected hashes (latest published release)</h3>
      <DownloadTable />
      <p class='muted small'>
        Hashes are produced by <code>scripts/package-linux.sh</code> with <code>sha256sum</code>{' '}
        into <code>dist/SHA256SUMS</code>. KeeRust does not maintain a second checksum pipeline.
      </p>
    </section>
  )
}
