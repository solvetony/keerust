# KeeRust vault upgrade and post-quantum resilience

## Decision

**RQDBX 1.0** uses a 512 MiB Argon2id profile, separate entry keys and a required external `.rqkey` for the signed and encrypted vault root. See [KDBX 4.1 vs RQDBX 1.0](KDBX_4_1_VS_RQDBX_1_0.md) for the format comparison and [storage and recovery](README.md#rqdbx-10) for operating instructions. The KDBX-specific notes below concern KeePass interoperability.

## What this protects

For a stolen database, the attacker must recover the unlock factors or defeat symmetric encryption. The existing AES-256 cipher is already a strong choice under known quantum search models. [NIST's post-quantum FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs) explains why a simple halving of key length is a poor estimate of practical quantum attack cost. The main upgrade benefits are memory-hard password derivation and keyed protection against file tampering. No format can turn a guessable password into 256 bits of entropy or protect plaintext on a compromised machine.

| Option | Assessment |
| --- | --- |
| KDBX 3.1 | Required for the original application and its exact token derivation. The AES transform is CPU intensive with little memory cost. Its block hashes lack the keyed authentication provided in KDBX 4. |
| [KDBX 4.1](https://keepass.info/help/kb/kdbx.html) | Documented file structure, authenticated header and ordered blocks, and support for memory-hard key derivation. The original KeePassX cannot open it. |
| RQDBX 1.0 | ML-KEM-1024 with X448 protects the root message. ML-DSA-87 with Ed448 signs the root. Both require the same external `.rqkey`. Store it separately and keep a secure backup. |

**Strongest practical factor choice.** Keep the existing token and use a strong unique master passphrase. For high-assurance use add an independently generated 32-byte random key file, kept separately from the database with a protected offline backup. Require all selected factors. Do not add an easier parallel recovery path. Loss of any required factor can permanently prevent recovery. Existing encrypted snapshots remain vulnerable to their original factor strength even after migration.

## Same YubiKey, two derivation paths

Preserve first-device selection, slots 1 and 2, Press and Passive, blocking touch requests, one reinitialization retry on failure and fixed versus variable recovery behavior. Do not reset, program or export the device secret. Retain password-only, file-only, device-only and combined modes. Device-only is a compatibility option with a lower assurance ceiling.

The [Yubico OTP interface](https://docs.yubico.com/yesdk/users-manual/application-otp/commands-challenge-response.html) returns a 20-byte HMAC-SHA1 response. Hashing it into a 32-byte value cannot increase its entropy. SHA-1 collision results do not automatically break HMAC-SHA1, but [NIST plans to retire SHA-1 for applying protection by the end of 2030](https://www.nist.gov/news-events/news/2022/12/nist-transitioning-away-sha-1-all-applications). Keep this limitation visible. Do not advertise a token-only file as having 256-bit or certified post-quantum security.

Use the [KeePassXC composite-key implementation](https://github.com/keepassxreboot/keepassxc/blob/develop/src/keys/CompositeKey.cpp) as a compatibility target for the new path. Hardware challenge conventions are application-specific. The KDBX specification alone cannot guarantee token interoperability.

| Step | Original KDBX 3.1 | Proposed KDBX 4.1 |
| --- | --- | --- |
| Challenge input | 32-byte master seed | Fresh 32-byte Argon2 salt, distinct from the master seed |
| Hardware operation | Seed followed by 32 bytes of 0x20, selected OTP slot | Reuse the same 64-byte transport with the new challenge input. Verify both slot modes against independent fixtures before claiming compatibility. |
| Device component C | SHA-256 of the raw response, omitted entirely when absent | Same component, consumed before the KDF |
| Derivation | AES transform of the hash of ordinary components, followed by SHA-256(master seed ‖ C ‖ transformed key) | SHA-256(password component ‖ file component ‖ C), omitting absent components, then Argon2id and the specified KDBX 4 encryption and MAC key schedule |

Separate the device exchange in src/keys.rs from the legacy final-key calculation. Never call the existing final_key routine for v4. Keep the master seed, KDF salt, IV and inner stream material fresh on every save. No automatic retry without a token if a challenge fails. The current 32-byte challenge path should reject unsupported salt lengths for token files until tested. Recovery must use the correct version-specific challenge too.

## CPU measurements and CUDA

The Docker environment reported an Intel Core i5-12500H with AES and AVX2 instructions and an NVIDIA GeForce RTX 3050 Ti Laptop GPU with 4096 MiB, driver 595.112.07. The CUDA compiler was absent from PATH. No GPU kernel was benchmarked.

An isolated Rust release build used RustCrypto argon2 0.5.3 with its zeroize feature. Each timing covers one hash_password_into call including workspace allocation, with a 32-byte synthetic input, 32-byte salt, 32-byte output, Argon2id v1.3, three passes and four lanes. Lanes do not guarantee four executing threads. The first call was a warm-up. These are indicative KDF timings, excluding device touch, worker startup, file parsing and durable writes.

| RAM | Warm-up | Three measured calls | Median |
| --- | ---: | --- | ---: |
| 64 MiB | 98 ms | 99, 97, 99 ms | 99 ms |
| 128 MiB | 204 ms | 202, 199, 200 ms | 200 ms |
| 256 MiB | 410 ms | 411, 434, 480 ms | 434 ms |

Start with **256 MiB, three passes, four lanes** on this laptop. An operation that opens and rewrites a v4 file needs two derivations, roughly 0.87 seconds at that median, plus token actions. Offer 128 MiB for repeated operations and 64 MiB for constrained devices at creation or explicit rekey. The 64 MiB configuration follows the lower-memory profile in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html). Store exact parameters per file. KDBX records bytes, RustCrypto expects KiB. Validate conversions, lengths and resource caps before allocating or invoking hardware. Reject excessive parameters without silently changing them.

**Memory policy matters more than raw speed.** The container reports an 8 MiB soft locked-memory limit. None of the tested workspaces fits that allowance. The timings used ordinary memory with synthetic inputs. If strict mode requires locking all sensitive pages, use an explicitly allocated, locked and wiped workspace via [hash_password_into_with_memory](https://docs.rs/argon2/latest/argon2/struct.Argon2.html#method.hash_password_into_with_memory). Check the full worker budget before accepting credentials. Refuse strict unlock if protections cannot be established. Never retain the derived key to improve timings.

**Ship a CPU implementation first.** CUDA would introduce a second sensitive memory domain, device access in the sandbox, driver dependencies and per-worker initialization. [NVIDIA's guidance](https://docs.nvidia.com/cuda/cuda-c-best-practices-guide/index.html) emphasizes transfer overhead. A speedup for a single interactive derivation is unproven. Keep GPU access off in strict mode. Only explore an opt-in backend with synthetic inputs if measurements show an actual bottleneck. Compare end-to-end cold and warm timings and verify identical bytes against CPU vectors. Select CPU before handling secrets when CUDA is absent or fails its startup self-test. If a device fails mid-operation, abort, discard the partial output and require fresh authorization. Never lower KDF costs during fallback.

## Migration workflow

1. Add **Database → Database settings → Security → File format** with **KeePassX compatible (3.1)** and **Modern (4.1)**. Default existing files to their detected format. Show required factors, token prompts and compatibility consequences. Use **Save as** for conversions.
2. Authenticate the old immutable ciphertext with its original factor path. Validate it completely before producing output. Keep the same factors unless the user explicitly changes them. For token saves, expect one old challenge and one fresh destination challenge, with an additional touch for independent reopening.
3. Reuse the bounded worker. Stream into a new encrypted temporary file. Implement the v4 variable dictionary, key schedule, authenticated header and blocks, terminal block, inner header and attachment references. Verify block MACs before decryption and decompression. Convert protected values, attachments and history without plaintext files. The current XML scanner cannot simply copy v3 binaries into the v4 inner header.
4. Sync, independently reopen using the destination factors and compare logical fields, protection flags, UUIDs, history, attachments, group settings, icons, deleted objects and Auto-Type associations. Publish atomically without overwriting the source. Preserve the original on every failure. Keep the old copy offline until verification and backup recovery succeed.
5. Use the same process for downgrade. Block conversion when v4-only fields cannot be represented losslessly. Never create automatic legacy mirrors. A valid old file can still be replayed without separately trusted version state.

## Release checks

Use independent KDBX 4.1 fixtures in tests/data and published Argon2 vectors. Cover missing and incorrect factors, token-only, mixed factors, both slots, fixed and variable modes, touch timeout, device removal, changed salt, wrong MAC, reordered or truncated blocks, oversized KDF parameters, cancelled conversion, disk-full writes and untouched originals. Cross-open with an independent KDBX 4 implementation and physical devices before promising interoperability. Continue running the existing legacy suite unchanged. Keep Dioxus, offline controls and one-symbol Auto-Type independent of the storage version.
