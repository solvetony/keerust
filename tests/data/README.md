# Compatibility fixtures

The original 35 synthetic database, key and XML files are unchanged copies from the tests/data directory of cryptofuture/keepassx at commit 6e441b6711edb123dfdfe89388c20d9b96c4f066. The two unused *.kdb.key and *.kdbx.key sidecars were omitted.

The upstream copyright notice and license texts are included in COPYING, LICENSE.GPL-2 and LICENSE.GPL-3. All credentials here are public test data.

Example.kdbx is an additional synthetic fixture written with PyKeePass 4.2.0 using the 4.1 layout, AES-256 and Argon2id. Its public master password is sample. It contains an Example entry and a file.txt attachment. PyKeePass is not required to run the tests.

Login.kdbx and Login.rqdbx are KeeRust-generated, synthetic test files using the public master password `masterpw`. Login.rqkey is the public test-only external private key for Login.rqdbx. Never reuse it for real data. The legacy fixture uses Salsa20 for protected fields. The indexed copy uses separate AES-256-GCM record keys, ChaCha20 inside each entry and a 512 MiB Argon2id workspace. Both include three entries, protected usernames and passwords in reverse XML order, unrelated protected fields, multi-byte Unicode and a layout rejection case. The desktop portal test is restricted to the first RQDBX entry with public values `keerust` and `sample`.

SlotTwo.kdbx is a synthetic KDBX 3.1 database created independently using Python hashlib and OpenSSL AES. It uses the public password `päss Ω`, an arbitrary key file containing bytes 0 through 255 repeated 100 times, and a simulated slot 2 with a 20-byte test key filled with 0x02. The simulated device signs the 64-byte padded challenge used by the KeePassX fork.

SlotTwoXml.kdbx uses the same synthetic header, password and simulated slot as SlotTwo.kdbx. SlotTwoXml.key contains 64 decoded bytes from 0 through 63. The cloned KeePassX fork's FileKey, CompositeKey, YubiKey driver and AES implementation generated the test ciphertext using a simulated HMAC response and a synthetic XML payload.
