# KDBX 4.1 vs RQDBX 1.0

**Choose KDBX 4.1 for KeePass interoperability. Choose RQDBX 1.0 for direct entry access, per-entry key rotation and a mandatory external private key.** RQDBX requires KeeRust and a plan for backing up the key separately from the database.

## Unlock and recovery

| Requirement | KDBX 4.1 in KeeRust | RQDBX 1.0 |
|---|---|---|
| Configured credentials | Password, KeeRust key file and/or YubiKey | Same choices, plus the matching `.rqkey` |
| Required external hybrid keys | None | One `.rqkey` containing the signing key and encryption subkey |
| Backup recovery | Database and all configured credentials | Database, matching `.rqkey` and all configured credentials |
| Master password change | No `.rqkey` involved | Keeps the same `.rqkey` |

**Losing every copy of the `.rqkey` makes the RQDBX vault and its backups unrecoverable, even with all other credentials.** The `.rqkey` is not password-encrypted. It is separate from the optional KeeRust key file and cannot replace it.

## Post-quantum coverage

KDBX 4.1 requires **no post-quantum public-key algorithms**. RQDBX 1.0 requires **two**, each paired with a classical algorithm.

| Role | KDBX 4.1 | RQDBX 1.0 |
|---|---|---|
| Establish a secret for root encryption | None required | [ML-KEM-1024](https://csrc.nist.gov/pubs/fips/203/final) with X448 |
| Sign the vault root | None required | [ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) with Ed448 |

The [indexed reader](src/vault/indexed.rs) authenticates the directory using the ordinary factors. The [hybrid implementation](src/vault/indexed/hybrid.rs) then requires **one additional possession factor**, the external `.rqkey` file. It checks both algorithm pairs and key bindings, decrypts the root message and verifies its signature. The two algorithms share one file, not two independent factors. A copy of the whole folder captures both files unless you separate them.

Zero here means KDBX needs no public-key operation, not that it lacks protection against quantum threats. Both formats can use AES-256 and Argon2id. The algorithm count measures coverage, not bits of security, a percentage improvement or a multiplier for vault confidentiality.

## What changes on disk

The KDBX column distinguishes the [KeePass file specification](https://keepass.info/help/kb/kdbx.html) from the subset supported by KeeRust. The RQDBX column describes the [indexed store](src/vault/indexed.rs), [record processing](src/vault/indexed/xml.rs) and [shared derivation code](src/vault/rqdbx.rs).

| Property | KDBX 4.1 | RQDBX 1.0 |
|---|---|---|
| Compatibility | Established KeePass ecosystem. Check support for the chosen cipher, KDF and hardware challenge in each client. | KeeRust-specific. SQLite tools cannot decrypt entries. |
| Layout | Public header followed by an authenticated encrypted stream containing the inner header, attachments and XML. | SQLite application ID RQD1, public derivation parameters, encrypted directory and separate encrypted records for metadata, entries and attachments. |
| Compression | The stream header flags whether the payload uses gzip. | Entries and attachments are uncompressed before encryption. Indexed RQDBX has no gzip flag, and KeeRust's RQDBX staging stream is uncompressed. |
| Encryption and integrity | KeeRust reads AES-256-CBC, ChaCha20 and Twofish profiles. SHA-256 header checksum, keyed header authentication and HMAC-SHA-256 for ordered ciphertext blocks. | AES-256-GCM authenticates the directory and each record. The directory authenticates the header. Record position is bound to authentication. Each encryption uses a fresh random 96-bit nonce. |
| Password derivation | Format supports AES-KDF, Argon2d and Argon2id. KeeRust's 4.x reader accepts bounded Argon2d and Argon2id v1.3 profiles. | Fixed Argon2id v1.3, 512 MiB, three passes and four lanes. Other profiles are rejected. |
| Key hierarchy | A vault-wide payload encryption key and separately derived authentication keys. | The encrypted directory contains the signed, encrypted 256-bit root. HMAC-SHA-256 derives record keys using a format label, record kind and random 256-bit revision. The directory uses unlock-derived key material. |
| Hybrid protection | No required asymmetric layer. | ML-DSA-87 + Ed448 signs the root. ML-KEM-1024 + X448 protects its OpenPGP message. The required OpenPGP v6 private key is stored in the external `.rqkey`, not in the database. |
| Protected fields | An inner stream protects selected XML values within the encrypted payload. | A separate ChaCha20 stream per entry protects selected fields inside the authenticated record. This adds no independent unlock factor. |
| Reading one entry | Sequential stream processing. KeeRust can limit which fields it retains. | Direct reads authenticate the directory and selected record. A successful read of one entry does not verify all other records. |
| Saving | KeeRust rewrites the encrypted stream. | A direct entry edit refreshes the record revision, derived key and inner seed. Unchanged entries can keep their ciphertext. Commit refreshes the directory salt and master seed. Larger operations may rebuild the store. |
| Metadata visible without unlocking | File length, public header, KDF settings and block framing. | File length, SQLite structure, public KDF parameters, encrypted row sizes and observable changes between copies. Entry boundaries can reveal more about edits. |
| YubiKey | KeeRust uses the configured challenge-response slot with the KDF salt for 4.1. | Same slot, touch policy and challenge-response mechanism. Fresh salts can require new responses. The existing HMAC-SHA1 factor is retained. |
| Rollback | A valid older copy can still authenticate. | Same limitation. Per-record authentication does not establish which whole file is newest. |

**Key separation has limits.** Record keys are distinct but share a root. Whoever can unlock the vault can derive all its record keys. Rotating an entry key does not revoke an old backup or provide forward secrecy for previously copied data.

RQDBX has not undergone independent cryptographic review. Neither format has a demonstrated end-to-end quantum security rating here. See [NIST's post-quantum FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) for why key length alone does not establish practical quantum attack cost.

## Migration checklist

1. Keep the original KDBX and its credentials. In KeeRust, select **Database → Upgrade to RQDBX 1.0** and choose an unused destination.
2. Enter a name without an extension, such as `Personal`. KeeRust creates `Personal` and `Personal.rqkey` in the same folder. New databases and KeePass 1 imports use the same naming rule.
3. Back up the key securely. Close the new database before moving the key to separate protected storage. Keep it accessible while using the vault.
4. Reopen with **Choose RQKEY** and the original credentials. Use the exact same KeeRust key file and YubiKey slot, if applicable.
5. Test recovery from backups using synthetic data. Check groups, entries, history, protected fields, attachments and Auto-Type. See [KeeRust migration notes](README.md#rqdbx-10).
