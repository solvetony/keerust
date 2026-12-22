import { APP } from '../data/release.js'

export function Formats () {
  return (
    <article>
      <h1>Formats: RQDBX and KDBX</h1>
      <p class='page-intro'>
        KeeRust creates new vaults as <strong>RQDBX 1.0</strong> and can work with selected
        KeePass KDBX profiles. Compatibility depends on the file's settings, not its extension
        alone.
      </p>

      <h2>RQDBX 1.0</h2>
      <p>
        KDBX stores the vault as an encrypted stream. RQDBX uses SQLite as a container for an
        encrypted directory and separately encrypted entries, attachments and metadata. KeeRust
        can fetch one entry through the directory rather than going through every other entry.
        Normal SQLite tools cannot read the passwords.
      </p>
      <table>
        <thead>
          <tr>
            <th>What changes</th>
            <th>RQDBX 1.0</th>
            <th>KDBX 4.x</th>
            <th>Legacy KDBX 3.1</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Open a record</td>
            <td>The directory points directly to it.</td>
            <td>Process the encrypted stream.</td>
            <td>Process the encrypted stream.</td>
          </tr>
          <tr>
            <td>Edit a record</td>
            <td>
              A direct edit gives that record a new key; other entries can keep their existing
              ciphertext.
            </td>
            <td>KeeRust rewrites the encrypted stream.</td>
            <td>KeeRust rewrites the encrypted stream.</td>
          </tr>
          <tr>
            <td>Unlock cost</td>
            <td>Fixed Argon2id profile with 512 MiB of working memory, even for small vaults.</td>
            <td>Configurable; KeeRust accepts a subset of Argon2 profiles.</td>
            <td>AES-based key derivation, within KeeRust's round limit.</td>
          </tr>
          <tr>
            <td>What you need to restore</td>
            <td>
              The vault, its matching <code>.rqkey</code> and all configured unlock factors.
            </td>
            <td>The vault and all configured unlock factors.</td>
            <td>The vault and all configured unlock factors.</td>
          </tr>
        </tbody>
      </table>

      <h2>RQDBX cryptography (design note)</h2>
      <p>
        RQDBX uses two hybrid public-key pairs to protect the vault's root key:{' '}
        <strong>ML-KEM-1024 + X448</strong> for encryption and{' '}
        <strong>ML-DSA-87 + Ed448</strong> for signing. Both depend on the same{' '}
        <code>.rqkey</code>, not two separate unlock factors. KDBX does not require public-key
        algorithms for the vault.
      </p>
      <div class='notice'>
        <strong>This is a design difference, not a security rating.</strong> RQDBX has not had
        an independent cryptographic review. See the technical format comparison in the{' '}
        <a href={`${APP.repo}/blob/main/KDBX_4_1_VS_RQDBX_1_0.md`}>
          KDBX_4_1_VS_RQDBX_1_0.md
        </a>{' '}
        document for details and limits.
      </div>

      <h2>Supported KDBX settings</h2>
      <p>
        For <strong>KDBX 4.0 and 4.1</strong>, KeeRust supports AES-256, ChaCha20 and Twofish
        with Argon2d or Argon2id v1.3. Supported Argon2 settings are 1 to 256 MiB of memory, 1 to
        10 passes and 1 to 16 lanes. KeeRust does not support AES-KDF for KDBX 4.x.
      </p>
      <ul>
        <li>
          <strong>File Limits</strong> can reject files that otherwise use a supported format
          (default max 100 MB per format).
        </li>
        <li>
          With a YubiKey, use the original challenge-response slot. Detection can find a working
          slot but cannot tell you which one a vault was saved with.
        </li>
        <li>
          <strong>Save database as</strong> makes an encrypted copy in the current format, not a
          conversion. The Rust library supports conversion to KDBX 4.0, 4.1 and legacy 3.1 where
          the source permits it.
        </li>
        <li>
          CSV export is <strong>plaintext</strong>, not a safe substitute for a vault backup.
        </li>
      </ul>

      <h2>Backups and migration</h2>
      <div class='notice'>
        <strong>
          Losing every copy of <code>.rqkey</code> makes the vault and its backups unrecoverable.
        </strong>{' '}
        The <code>.rqkey</code> is not password-encrypted. It is required in addition to any
        password, optional key file or YubiKey you configured. Changing the master password does
        not replace it.
      </div>
      <ol>
        <li>
          To migrate a KDBX vault, open it and choose{' '}
          <strong>Database {'>'} Upgrade to RQDBX 1.0</strong>. Use a new name. KeeRust verifies
          the new copy and leaves the original open and unchanged.
        </li>
        <li>
          Back up the new vault and its matching <code>.rqkey</code>. Close the vault, then move
          the key to separate protected storage. Do not sync or archive both files together by
          default.
        </li>
        <li>
          Reopen using <strong>Choose RQKEY</strong> and the original unlock factors. Keep the
          exact original key file and YubiKey slot if you used them. Test recovery from the
          backups before relying on them.
        </li>
      </ol>
    </article>
  )
}
