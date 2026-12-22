# RQDBX 1.0 benchmarks

The [database benchmark](vault.rs) measures KDBX conversion, catalog loading, reading one title and saving one title. Its synthetic inputs target 50 MB and 100 MB, each with 1,000 entries and three attachments. The benchmark checks attachment hashes and reads back the edited title.

## Interpreting results

- RQDBX uses Argon2id v1.3 with 512 MiB, three passes and four lanes. Record the hardware and build configuration alongside timings.
- The database size excludes the required `.rqkey`. Include both files when estimating total storage. Use a fresh destination for each trial because KeeRust will not overwrite an existing key.
- The [OpenPGP benchmark](hybrid.rs) measures individual operations. Its timings are not full vault unlock times. Neither benchmark measures desktop interaction or physical YubiKey response time.

See [KDBX 4.1 vs RQDBX 1.0](../../KDBX_4_1_VS_RQDBX_1_0.md) for the storage and recovery requirements.
