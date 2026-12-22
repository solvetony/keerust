use super::{BASE64_STANDARD, Database, decode};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use pgp::{
    composed::{
        CleartextSignedMessage, Deserializable, DetachedSignature, EncryptionCaps, KeyType,
        Message, MessageBuilder, PublicOrSecret, SecretKeyParamsBuilder, SignedPublicKey,
        SignedSecretKey, SubkeyParamsBuilder,
    },
    crypto::{
        aead::AeadAlgorithm, ecc_curve::ECCCurve, hash::HashAlgorithm,
        public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm,
    },
    packet::{Signature, SignatureType},
    types::{KeyDetails, KeyVersion, Password, S2kParams, SecretParams, StringToKey, Timestamp},
};
use std::io::{Read, Seek};
use zeroize::Zeroizing;

pub(super) const PUBLIC: &str = "OpenPGP Public Key";
pub(super) const PRIVATE: &str = "OpenPGP Private Key";
pub(super) const GROUP: &str = "GPG Keys";
pub(super) const KEY_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const SIGNATURE_LIMIT: usize = 6 * 1024 * 1024;

pub(super) fn check_size(size: u64, limit_mb: u16) -> Result<()> {
    ensure!(
        size <= u64::from(limit_mb) * 1_000_000,
        "Text exceeds the {limit_mb} MB GPG Master limit. Adjust it in Settings > File Limits."
    );
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Profile {
    Hybrid,
    Balanced,
    Curve25519,
    Rsa4096,
}

pub(super) const PROFILES: &[Profile] = &[
    Profile::Hybrid,
    Profile::Balanced,
    Profile::Curve25519,
    Profile::Rsa4096,
];

impl Profile {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "Hybrid v6: ML-DSA-87 + Ed448 / ML-KEM-1024 + X448",
            Self::Balanced => "Hybrid v6: ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519",
            Self::Curve25519 => "Classical v4: Ed25519 / Curve25519",
            Self::Rsa4096 => "Classical v4: RSA-4096",
        }
    }
}

pub(super) struct Key {
    pub(super) title: String,
    pub(super) private: bool,
    pub(super) fingerprint: String,
}

pub(super) struct Material {
    pub(super) key: Key,
    public: String,
    secret: Zeroizing<String>,
    pass: Zeroizing<String>,
}

pub(super) fn generate(uid: &str, pass: Zeroizing<String>, profile: Profile) -> Result<Material> {
    ensure!(
        !uid.trim().is_empty() && !pass.is_empty(),
        "Enter a user ID and a password"
    );
    let (version, primary, encryption) = match profile {
        Profile::Hybrid => (
            KeyVersion::V6,
            KeyType::MlDsa87Ed448,
            KeyType::MlKem1024X448,
        ),
        Profile::Balanced => (
            KeyVersion::V6,
            KeyType::MlDsa65Ed25519,
            KeyType::MlKem768X25519,
        ),
        Profile::Curve25519 => (
            KeyVersion::V4,
            KeyType::Ed25519Legacy,
            KeyType::ECDH(ECCCurve::Curve25519Legacy),
        ),
        Profile::Rsa4096 => (KeyVersion::V4, KeyType::Rsa(4096), KeyType::Rsa(4096)),
    };
    let mut rng = rand10::rng();
    let mut key = SecretKeyParamsBuilder::default()
        .version(version)
        .key_type(primary)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(uid.to_owned())
        .feature_seipd_v2(version == KeyVersion::V6)
        .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256].into_iter().collect())
        .preferred_hash_algorithms(
            [HashAlgorithm::Sha512, HashAlgorithm::Sha256]
                .into_iter()
                .collect(),
        )
        .subkey(
            SubkeyParamsBuilder::default()
                .version(version)
                .key_type(encryption)
                .can_encrypt(EncryptionCaps::All)
                .build()?,
        )
        .build()?
        .generate(&mut rng)?;
    let pw = Password::from(pass.as_str());
    key.primary_key.set_password(&mut rng, &pw)?;
    for sub in &mut key.secret_subkeys {
        sub.key.set_password(&mut rng, &pw)?;
    }
    material(PublicOrSecret::Secret(key), pass)
}

pub(super) fn import(
    data: &[u8],
    prompt: impl FnOnce() -> Result<Option<Zeroizing<String>>>,
) -> Result<Option<Material>> {
    ensure!(data.len() <= KEY_LIMIT, "Key exceeds 4 MiB");
    let (mut keys, _) = PublicOrSecret::from_reader_many(data)?;
    let key = keys.next().context("No OpenPGP key found")??;
    ensure!(keys.next().is_none(), "Import one key at a time");
    key.verify_bindings()?;
    if let PublicOrSecret::Secret(sk) = &key {
        check_unlock_cost(sk)?;
    }
    let mut pass = Zeroizing::default();
    if let PublicOrSecret::Secret(sk) = &key
        && (sk.primary_key.secret_params().is_encrypted()
            || sk
                .secret_subkeys
                .iter()
                .any(|k| k.key.secret_params().is_encrypted()))
    {
        let Some(input) = prompt()? else {
            return Ok(None);
        };
        let pw = Password::from(input.as_str());
        sk.primary_key.unlock(&pw, |_, _| Ok(()))??;
        for sub in &sk.secret_subkeys {
            sub.key.unlock(&pw, |_, _| Ok(()))??;
        }
        pass = input;
    }
    Ok(Some(material(key, pass)?))
}

fn material(key: PublicOrSecret, pass: Zeroizing<String>) -> Result<Material> {
    let (cert, secret) = match key {
        PublicOrSecret::Public(cert) => (cert, Zeroizing::default()),
        PublicOrSecret::Secret(sk) => (
            sk.to_public_key(),
            Zeroizing::new(sk.to_armored_string(Default::default())?),
        ),
    };
    let uid = cert
        .details
        .users
        .first()
        .and_then(|user| user.id.as_str())
        .context("Missing UTF-8 key identity")?;
    ensure!(!uid.chars().any(char::is_control), "Invalid key identity");
    let fingerprint = format!("{:X}", cert.fingerprint());
    let private = !secret.is_empty();
    let kind = if private { "Private" } else { "Public" };
    let title = format!("{kind} | {uid} | {fingerprint}");
    Ok(Material {
        key: Key {
            title,
            private,
            fingerprint,
        },
        public: cert.to_armored_string(Default::default())?,
        secret,
        pass,
    })
}

fn active(sig: &Signature, created: Timestamp) -> bool {
    let now = Timestamp::now().as_secs();
    let Some(signed) = sig.created() else {
        return false;
    };
    created.as_secs() <= now
        && signed.as_secs() <= now
        && sig
            .key_expiration_time()
            .and_then(|d| d.as_secs())
            .is_none_or(|d| created.as_secs().saturating_add(d) > now)
        && sig
            .signature_expiration_time()
            .and_then(|d| d.as_secs())
            .is_none_or(|d| signed.as_secs().saturating_add(d) > now)
}

fn primary(cert: &SignedPublicKey) -> Result<&Signature> {
    cert.verify_bindings()?;
    ensure!(cert.details.revocation_signatures.is_empty(), "Key revoked");
    let sig = cert
        .details
        .direct_signatures
        .iter()
        .chain(
            cert.details
                .users
                .iter()
                .filter(|_| cert.version() != KeyVersion::V6)
                .flat_map(|u| &u.signatures),
        )
        .max_by_key(|s| s.created())
        .context("No self-signature")?;
    ensure!(
        sig.typ() != Some(SignatureType::CertRevocation) && active(sig, cert.created_at()),
        "Key expired or revoked"
    );
    Ok(sig)
}

pub(super) fn public(data: &[u8], expected: &str) -> Result<SignedPublicKey> {
    let cert = certificate(data, expected)?;
    primary(&cert)?;
    Ok(cert)
}

pub(super) fn certificate(data: &[u8], expected: &str) -> Result<SignedPublicKey> {
    let (cert, _) = SignedPublicKey::from_reader_single(data)?;
    ensure!(
        format!("{:X}", cert.fingerprint()) == expected,
        "Key fingerprint mismatch"
    );
    Ok(cert)
}

pub(super) enum Policy {
    HybridOnly,
    Compatible,
}

pub(super) fn encrypt(certs: &[SignedPublicKey], text: &[u8], policy: Policy) -> Result<String> {
    ensure!(!certs.is_empty(), "Select recipients");
    let mut recipients = Vec::new();
    for cert in certs {
        let sub = cert
            .public_subkeys
            .iter()
            .filter(|sub| {
                let hybrid = matches!(
                    sub.algorithm(),
                    PublicKeyAlgorithm::MlKem768X25519 | PublicKeyAlgorithm::MlKem1024X448
                );
                (hybrid || matches!(policy, Policy::Compatible))
                    && sub.algorithm().can_encrypt()
                    && !sub
                        .signatures
                        .iter()
                        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
                    && sub
                        .signatures
                        .iter()
                        .max_by_key(|s| s.created())
                        .is_some_and(|s| {
                            s.key_flags().encrypt_comms() && active(s, sub.created_at())
                        })
            })
            .max_by_key(|s| s.created_at())
            .context("No usable encryption subkey. Check key expiry and the hybrid requirement.")?;
        recipients.push(sub);
    }
    let mut rng = rand10::rng();
    let builder = MessageBuilder::from_reader("", text);
    if recipients.iter().all(|sub| sub.version() == KeyVersion::V6) {
        let mut message = builder.seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            Default::default(),
        );
        for sub in recipients {
            message.encrypt_to_key(&mut rng, sub)?;
        }
        Ok(message.to_armored_string(&mut rng, Default::default())?)
    } else {
        let mut message = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        for sub in recipients {
            message.encrypt_to_key(&mut rng, sub)?;
        }
        Ok(message.to_armored_string(&mut rng, Default::default())?)
    }
}

fn signing_subkeys(cert: &SignedPublicKey) -> impl Iterator<Item = &pgp::packet::PublicSubkey> {
    cert.public_subkeys
        .iter()
        .filter(|sub| {
            !sub.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
                && sub
                    .signatures
                    .iter()
                    .max_by_key(|s| s.created())
                    .is_some_and(|s| s.key_flags().sign() && active(s, sub.created_at()))
        })
        .map(|sub| &sub.key)
}

pub(super) fn verify_detached(
    cert: &SignedPublicKey,
    armor: &[u8],
    mut data: impl Read + Seek,
) -> Result<String> {
    let (signed, _) = DetachedSignature::from_armor_single(armor)
        .context("Expected a detached OpenPGP signature")?;
    let signature = signed.signature;
    ensure!(
        signature.typ() == Some(SignatureType::Binary),
        "Expected a binary file signature"
    );
    let mut valid =
        primary(cert)?.key_flags().sign() && signature.verify(&cert.primary_key, &mut data).is_ok();
    if !valid {
        for key in signing_subkeys(cert) {
            data.rewind()?;
            if signature.verify(key, &mut data).is_ok() {
                valid = true;
                break;
            }
        }
    }
    ensure!(valid, "File signature not verified with the selected key");
    Ok(format!("Valid file signature by {:X}", cert.fingerprint()))
}

pub(super) fn verify(certs: &[SignedPublicKey], text: &[u8]) -> Result<String> {
    let (signed, _) = CleartextSignedMessage::from_armor(text)?;
    ensure!(signed.signatures().len() == 1, "Expected one signature");
    for cert in certs {
        if (primary(cert)?.key_flags().sign() && signed.verify(&cert.primary_key).is_ok())
            || signing_subkeys(cert).any(|key| signed.verify(key).is_ok())
        {
            return Ok(format!("Valid signature by {:X}", cert.fingerprint()));
        }
    }
    anyhow::bail!("Signature not verified with the checked keys")
}

pub(super) fn private(data: &[u8], expected: &str) -> Result<SignedSecretKey> {
    let (key, _) = SignedSecretKey::from_reader_single(data)?;
    ensure!(
        format!("{:X}", key.fingerprint()) == expected,
        "Key fingerprint mismatch"
    );
    key.verify_bindings()?;
    check_unlock_cost(&key)?;
    Ok(key)
}

pub(super) fn post_quantum(data: &str) -> Result<bool> {
    let (key, _) = SignedPublicKey::from_reader_single(data.as_bytes())?;
    Ok(std::iter::once(key.algorithm())
        .chain(key.public_subkeys.iter().map(KeyDetails::algorithm))
        .any(|algorithm| {
            use PublicKeyAlgorithm::*;
            matches!(
                algorithm,
                MlKem768X25519
                    | MlKem1024X448
                    | MlDsa65Ed25519
                    | MlDsa87Ed448
                    | SlhDsaShake128s
                    | SlhDsaShake128f
                    | SlhDsaShake256s
            )
        }))
}

pub(super) fn protected(key: &SignedSecretKey) -> bool {
    key.primary_key.secret_params().is_encrypted()
        && key
            .secret_subkeys
            .iter()
            .all(|sub| sub.key.secret_params().is_encrypted())
}

pub(super) fn change_password(
    data: &[u8],
    fingerprint: &str,
    old: &str,
    new: &str,
) -> Result<Zeroizing<String>> {
    ensure!(
        !new.is_empty() && !new.contains('\0'),
        "Enter a new key password"
    );
    let mut key = private(data, fingerprint)?;
    let old = Password::from(old);
    let new = Password::from(new);
    let mut rng = rand10::rng();
    key.primary_key
        .remove_password(&old)
        .context("Could not unlock the private key with the current password")?;
    key.primary_key.set_password(&mut rng, &new)?;
    for sub in &mut key.secret_subkeys {
        sub.key
            .remove_password(&old)
            .context("Could not unlock a private subkey with the current password")?;
        sub.key.set_password(&mut rng, &new)?;
    }
    Ok(Zeroizing::new(key.to_armored_string(Default::default())?))
}

fn check_unlock_cost(key: &SignedSecretKey) -> Result<()> {
    for params in std::iter::once(key.primary_key.secret_params())
        .chain(key.secret_subkeys.iter().map(|sub| sub.key.secret_params()))
    {
        let SecretParams::Encrypted(params) = params else {
            continue;
        };
        let s2k = match params.string_to_key_params() {
            S2kParams::Aead { s2k, .. }
            | S2kParams::Cfb { s2k, .. }
            | S2kParams::MalleableCfb { s2k, .. } => s2k,
            _ => continue,
        };
        if let StringToKey::Argon2 { t, p, m_enc, .. } = s2k {
            ensure!(
                *t <= 10 && *p <= 16 && *m_enc <= 18,
                "Key password derivation exceeds KeeRust's resource limits"
            );
        }
    }
    Ok(())
}

fn signing_subkey(key: &SignedSecretKey) -> Result<Option<&pgp::packet::SecretSubkey>> {
    let cert = key.to_public_key();
    if primary(&cert)?.key_flags().sign() {
        return Ok(None);
    }
    Ok(Some(
        &key.secret_subkeys
            .iter()
            .find(|sub| {
                !sub.signatures
                    .iter()
                    .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
                    && sub
                        .signatures
                        .iter()
                        .max_by_key(|s| s.created())
                        .is_some_and(|s| s.key_flags().sign() && active(s, sub.created_at()))
            })
            .context("No usable signing key")?
            .key,
    ))
}

pub(super) fn sign(key: &SignedSecretKey, pass: &str, text: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(text)?;
    let mut rng = rand10::rng();
    let password = pass.into();
    let signed = match signing_subkey(key)? {
        Some(sub) => CleartextSignedMessage::sign(&mut rng, text, sub, &password)?,
        None => CleartextSignedMessage::sign(&mut rng, text, &key.primary_key, &password)?,
    };
    Ok(Zeroizing::new(signed.to_armored_bytes(Default::default())?))
}

pub(super) fn sign_detached(key: &SignedSecretKey, pass: &str, data: impl Read) -> Result<Vec<u8>> {
    let mut rng = rand10::rng();
    let password = pass.into();
    let hash = HashAlgorithm::Sha512;
    let sig = match signing_subkey(key)? {
        Some(sub) => DetachedSignature::sign_binary_data(&mut rng, sub, &password, hash, data)?,
        None => {
            DetachedSignature::sign_binary_data(&mut rng, &key.primary_key, &password, hash, data)?
        }
    };
    Ok(sig.to_armored_bytes(Default::default())?)
}

pub(super) fn decrypt(
    key: &SignedSecretKey,
    pass: &str,
    data: &[u8],
    limit_mb: u16,
) -> Result<Zeroizing<Vec<u8>>> {
    let (message, _) = Message::from_reader(data)?;
    let mut decrypted = message.decrypt(&pass.into(), key)?;
    if decrypted.is_compressed() {
        decrypted = decrypted.decompress()?;
    }
    let mut text = Zeroizing::new(Vec::new());
    decrypted
        .take(u64::from(limit_mb) * 1_000_000 + 1)
        .read_to_end(&mut text)?;
    check_size(text.len() as u64, limit_mb)?;
    Ok(text)
}

fn group(db: &Database) -> Result<Option<usize>> {
    let path = format!(
        "{}/{GROUP}",
        db.names.first().context("No vault root group")?
    );
    let mut matches = db
        .names
        .iter()
        .enumerate()
        .filter(|(_, name)| **name == path);
    let index = matches.next().map(|(i, _)| i);
    ensure!(
        matches.next().is_none(),
        "Multiple GPG Keys groups. Rename the duplicate first."
    );
    Ok(index)
}

pub(super) fn keys(db: &Database) -> Result<Vec<(usize, Key)>> {
    let Some(group) = group(db)? else {
        return Ok(Vec::new());
    };
    Ok(db
        .rows
        .iter()
        .filter(|row| row.1 == db.names[group])
        .filter_map(|row| {
            let (kind, rest) = row.2.split_once(" | ")?;
            let (_, fingerprint) = rest.rsplit_once(" | ")?;
            if !matches!(kind, "Private" | "Public")
                || !matches!(fingerprint.len(), 40 | 64)
                || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            Some((
                row.0,
                Key {
                    title: row.2.clone(),
                    private: kind == "Private",
                    fingerprint: fingerprint.to_owned(),
                },
            ))
        })
        .collect())
}

pub(super) fn is_key(db: &Database, index: usize) -> bool {
    keys(db).is_ok_and(|keys| keys.iter().any(|(i, _)| *i == index))
}

pub(super) fn group_path(db: &Database) -> Result<Option<&str>> {
    Ok(group(db)?.map(|index| db.names[index].as_str()))
}

impl Material {
    fn payload(&self) -> Result<Zeroizing<String>> {
        let fields = [
            self.key.title.as_str(),
            &self.public,
            &self.secret,
            &self.pass,
        ];
        let size = fields.iter().map(|f| f.len()).sum::<usize>() + 3;
        ensure!(size <= 60 * 1024, "Key exceeds the vault session limit");
        Ok(Zeroizing::new(fields.join("\0")))
    }
}

pub(super) fn save(
    db: &mut Database,
    material: &Material,
    wait: impl FnOnce(&mut dyn FnMut() -> Result<bool>, &str) -> Result<bool>,
) -> Result<bool> {
    ensure!(
        !keys(db)?
            .iter()
            .any(|(_, k)| k.fingerprint == material.key.fingerprint),
        "Key already in the vault"
    );
    let index = group(db)?.unwrap_or_default();
    update(db, "gpg-add", index, &material.payload()?, wait)
}

pub(super) fn update(
    db: &mut Database,
    action: &'static str,
    index: usize,
    value: &str,
    wait: impl FnOnce(&mut dyn FnMut() -> Result<bool>, &str) -> Result<bool>,
) -> Result<bool> {
    let Some(mut next) = request(db, action, index, value, wait, decode)? else {
        return Ok(false);
    };
    next.session = db.session.take().into();
    *db = next;
    Ok(true)
}

pub(super) fn classes(
    db: &Database,
    wait: impl FnOnce(&mut dyn FnMut() -> Result<bool>, &str) -> Result<bool>,
) -> Result<std::collections::HashMap<usize, bool>> {
    let Some(path) = group_path(db)? else {
        return Ok(Default::default());
    };
    Ok(request(db, "gpg-classes", 0, path, wait, |_, raw| {
        super::decode_payload(raw)?
            .lines()
            .map(|line| {
                let (index, pq) = line
                    .split_once('\t')
                    .context("Invalid key classification")?;
                Ok((index.parse()?, pq == "1"))
            })
            .collect()
    })?
    .unwrap_or_default())
}

pub(super) fn request<T: Send + 'static>(
    db: &Database,
    action: &'static str,
    index: usize,
    value: &str,
    wait: impl FnOnce(&mut dyn FnMut() -> Result<bool>, &str) -> Result<bool>,
    parse: impl FnOnce(&std::path::Path, &[u8]) -> Result<T> + Send + 'static,
) -> Result<Option<T>> {
    let mut payload = Zeroizing::new(BASE64_STANDARD.encode(db.fingerprint));
    payload.push('\0');
    payload.push_str(value);
    ensure!(
        payload.len() <= 61 * 1024,
        "Key exceeds the vault session limit"
    );
    let path = db.path.clone();
    let mut guard = db.session.borrow_mut();
    let worker = guard.as_mut().context("database session closed")?;
    ensure!(
        worker.path == path,
        "Database session path changed. Reopen the database."
    );
    let job = if let Some(pending) = worker.pending.as_ref() {
        let socket = pending.socket.try_clone()?;
        let broker = super::yubikey::broker::current()?;
        let mut input = keerust::vault::Locked::<65536>::new()?;
        let end = worker.env_len + payload.len();
        ensure!(end <= input.len(), "Session input too large");
        input[..worker.env_len].copy_from_slice(&worker.envelope[..worker.env_len]);
        input[worker.env_len..end].copy_from_slice(payload.as_bytes());
        std::thread::Builder::new().spawn(move || {
            super::yubikey::send_request_with_broker(
                &socket,
                action,
                &path,
                index,
                &input[..end],
                broker,
            )?;
            drop(input);
            super::yubikey::Pending::receive_from(&socket).map(|raw| parse(&path, &raw))
        })?
    } else {
        let child = worker.child.as_ref().context("Missing session worker")?;
        let mut input = std::fs::File::from(rustix::io::dup(
            child.stdin.as_ref().context("Missing session input")?,
        )?);
        let mut output = std::fs::File::from(rustix::io::dup(
            child.stdout.as_ref().context("Missing session output")?,
        )?);
        std::thread::Builder::new().spawn(move || {
            super::send_command(&mut input, action, index, &payload)?;
            drop(payload);
            super::read_frame(&mut output).map(|raw| parse(&path, &raw))
        })?
    };
    let message = match (action, worker.pending.is_some()) {
        ("gpg-classes", true) => "Reading OpenPGP key types. Touch the YubiKey if it blinks…",
        ("gpg-classes", false) => "Reading OpenPGP key types…",
        ("gpg-read", true) => "Reading the selected OpenPGP key. Touch the YubiKey if it blinks…",
        ("gpg-read", false) => "Reading the selected OpenPGP key…",
        ("gpg-password", true) => {
            "Changing the OpenPGP key password. Touch the YubiKey if it blinks…"
        }
        ("gpg-password", false) => "Changing the OpenPGP key password…",
        ("gpg-delete", true) => "Deleting the OpenPGP key. Touch the YubiKey if it blinks…",
        ("gpg-delete", false) => "Deleting the OpenPGP key…",
        (_, true) => "Saving OpenPGP key to the vault. Touch the YubiKey if it blinks…",
        (_, false) => "Saving OpenPGP key to the vault…",
    };
    let ready = wait(
        &mut || {
            if job.is_finished() {
                return Ok(true);
            }
            if let Some(pending) = worker.pending.as_mut() {
                ensure!(
                    pending.running()?,
                    "YubiKey helper stopped. Detect the key again."
                );
            }
            Ok(false)
        },
        message,
    );
    let result = match ready {
        Ok(true) => job
            .join()
            .map_err(|_| anyhow::anyhow!("Save worker panicked"))
            .and_then(|result| result),
        Ok(false) => {
            guard.take();
            return Ok(None);
        }
        Err(error) => Err(error),
    };
    match result {
        Ok(next) => next.map(Some),
        Err(error) => {
            guard.take();
            Err(error.context("Vault session closed. Reopen it before retrying."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PASS: &str = "test-only key password";

    fn roundtrip(profile: Profile) -> Result<()> {
        let material = generate(
            "Test <test@example.invalid>",
            Zeroizing::new(PASS.into()),
            profile,
        )?;
        let _payload = material.payload()?;
        let fp = &material.key.fingerprint;
        let key = private(material.secret.as_bytes(), fp)?;
        assert!(key.primary_key.secret_params().is_encrypted());
        assert!(key.secret_subkeys[0].key.secret_params().is_encrypted());
        let certs = [public(material.public.as_bytes(), fp)?];
        let msg = b"Secret message\n";
        let encrypted = encrypt(&certs, msg, Policy::HybridOnly);
        let encrypted = match profile {
            Profile::Hybrid | Profile::Balanced => encrypted?,
            _ => {
                assert!(encrypted.is_err());
                encrypt(&certs, msg, Policy::Compatible)?
            }
        };
        assert_eq!(&*decrypt(&key, PASS, encrypted.as_bytes(), 100)?, msg);
        let mut signed = sign(&key, PASS, msg)?;
        assert!(verify(&certs, &signed)?.contains(fp));
        let pos = signed
            .windows(6)
            .position(|s| s == b"Secret")
            .context("Missing cleartext")?;
        signed[pos] = b'X';
        assert!(verify(&certs, &signed).is_err());
        let binary = b"\0\xfffile\r\n";
        let armored = sign_detached(&key, PASS, &binary[..])?;
        assert!(verify_detached(&certs[0], &armored, std::io::Cursor::new(binary))?.contains(fp));
        assert!(
            verify_detached(&certs[0], &armored, std::io::Cursor::new(b"\0\xfffile\n")).is_err()
        );
        assert!(sign_detached(&key, "wrong password", &binary[..]).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_roundtrip() -> Result<()> {
        roundtrip(Profile::Hybrid)?;
        roundtrip(Profile::Balanced)
    }

    #[test]
    fn mixed_recipients_and_private_import() -> Result<()> {
        let hybrid = generate("Hybrid", Zeroizing::new(PASS.into()), Profile::Balanced)?;
        let classical = generate(
            "Classical",
            Zeroizing::new(PASS.into()),
            Profile::Curve25519,
        )?;
        let certs = [
            public(hybrid.public.as_bytes(), &hybrid.key.fingerprint)?,
            public(classical.public.as_bytes(), &classical.key.fingerprint)?,
        ];
        let text = b"To both recipients";
        assert!(encrypt(&certs, text, Policy::HybridOnly).is_err());
        let message = encrypt(&certs, text, Policy::Compatible)?;
        for material in [hybrid, classical] {
            let imported = import(material.secret.as_bytes(), || {
                Ok(Some(Zeroizing::new(PASS.into())))
            })?
            .context("Expected private key import")?;
            let secret = private(imported.secret.as_bytes(), &material.key.fingerprint)?;
            assert!(decrypt(&secret, "wrong password", message.as_bytes(), 100).is_err());
            assert_eq!(
                decrypt(&secret, &imported.pass, message.as_bytes(), 100)?.as_slice(),
                text
            );
        }
        Ok(())
    }

    #[test]
    fn classical_roundtrip() -> Result<()> {
        roundtrip(Profile::Curve25519)
    }

    #[test]
    #[ignore = "requires GnuPG"]
    fn detached_signature_gnupg() -> Result<()> {
        use std::{os::unix::fs::PermissionsExt, process::Command};

        let material = generate(
            "Release test",
            Zeroizing::new(PASS.into()),
            Profile::Curve25519,
        )?;
        let key = private(material.secret.as_bytes(), &material.key.fingerprint)?;
        let home = tempfile::tempdir()?;
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
        let file = home.path().join("KeeRust test.flatpak");
        let signature = file.with_extension("flatpak.asc");
        let certificate = home.path().join("signer.asc");
        fs::write(&file, b"\0\xfftest artifact\r\n")?;
        fs::write(&certificate, material.public.as_bytes())?;
        fs::write(
            &signature,
            sign_detached(&key, PASS, fs::File::open(&file)?)?,
        )?;
        let gpg = || {
            let mut gpg = Command::new("gpg");
            gpg.args(["--no-options", "--batch", "--homedir"])
                .arg(home.path());
            gpg
        };
        let imported = gpg().arg("--import").arg(&certificate).output()?;
        assert!(
            imported.status.success(),
            "{}",
            String::from_utf8_lossy(&imported.stderr)
        );
        let verify = || gpg().arg("--verify").arg(&signature).arg(&file).output();
        let verified = verify()?;
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        fs::write(&file, b"different artifact")?;
        assert!(!verify()?.status.success());
        Ok(())
    }

    #[test]
    #[ignore = "slow RSA generation"]
    fn rsa_roundtrip() -> Result<()> {
        roundtrip(Profile::Rsa4096)
    }

    #[test]
    fn vault_key_roundtrip() -> Result<()> {
        let material = generate("Test", Zeroizing::new(PASS.into()), Profile::Hybrid)?;
        let dir = tempfile::tempdir()?;
        for name in ["Login.rqdbx", "ProtectedStrings.kdbx"] {
            let path = dir.path().join(name);
            fs::copy(format!("tests/data/{name}"), &path)?;
            let rqkey = keerust::vault::rqkey_path(&path);
            if name == "Login.rqdbx" {
                fs::copy("tests/data/Login.rqkey", &rqkey)?;
            }
            let call = |op, index, value: &str| {
                let raw = format!("1\0masterpw\0\0\0{value}");
                super::super::worker(
                    op,
                    &path,
                    index,
                    raw.as_bytes(),
                    true,
                    &mut None,
                    &mut |_| Ok(()),
                )
            };
            let db = decode(&path, call("open", 0, "")?.as_bytes())?;
            assert!(group(&db)?.is_none());
            let save = |db: &Database, index, material: &Material| {
                let snapshot = BASE64_STANDARD.encode(db.fingerprint);
                let payload =
                    Zeroizing::new(format!("{snapshot}\0{}", material.payload()?.as_str()));
                call("gpg-add", index, &payload)
            };
            let saved = save(&db, 0, &material)?;
            let stale = save(&db, 0, &material).unwrap_err();
            assert!(stale.to_string().contains("Database changed"));
            let db = decode(&path, saved.as_bytes())?;
            let index = group(&db)?.context("Missing key group")?;
            let second = generate("Other", Zeroizing::new(PASS.into()), Profile::Curve25519)?;
            save(&db, index, &second)?;
            let reopened = call("open", 0, "")?;
            let db = decode(&path, reopened.as_bytes())?;
            let saved = keys(&db)?;
            assert_eq!(saved.len(), 2, "{name}");
            let i = saved
                .iter()
                .find(|(_, k)| k.fingerprint == material.key.fingerprint)
                .context("Missing saved key")?
                .0;
            assert_eq!(call("copy", i, "Password")?.as_str(), PASS);
            assert_eq!(
                call("attribute-copy", i, PRIVATE)?.as_str(),
                material.secret.as_str()
            );
            assert_eq!(call("attribute-copy", i, PUBLIC)?.as_str(), material.public);
            assert!(!reopened.contains(PASS));
            let classic = saved
                .iter()
                .find(|(_, k)| k.fingerprint == second.key.fingerprint)
                .context("Missing classic key")?
                .0;
            assert!(is_key(&db, i));
            let snapshot = BASE64_STANDARD.encode(db.fingerprint);
            let classes = call(
                "gpg-classes",
                0,
                &format!("{snapshot}\0{}", group_path(&db)?.unwrap()),
            )?;
            assert!(classes.lines().any(|line| line == format!("{i}\t1")));
            assert!(classes.lines().any(|line| line == format!("{classic}\t0")));
            let fingerprint = &material.key.fingerprint;
            const NEW: &str = "new test-only key password";
            let before = fs::read(&path)?;
            assert!(
                call(
                    "gpg-password",
                    i,
                    &format!("{snapshot}\0{fingerprint}\0wrong\0{NEW}")
                )
                .is_err()
            );
            assert_eq!(fs::read(&path)?, before);
            let changed = call(
                "gpg-password",
                i,
                &format!("{snapshot}\0{fingerprint}\0\0{NEW}"),
            )?;
            let db = decode(&path, changed.as_bytes())?;
            assert_eq!(call("open", 0, "")?, changed);
            assert_eq!(
                keys(&db)?
                    .iter()
                    .map(|(_, k)| &k.fingerprint)
                    .collect::<Vec<_>>(),
                saved
                    .iter()
                    .map(|(_, k)| &k.fingerprint)
                    .collect::<Vec<_>>()
            );
            assert_eq!(call("copy", i, "Password")?.as_str(), NEW);
            assert_eq!(call("copy", classic, "Password")?.as_str(), PASS);
            let rewrapped = call("attribute-copy", i, PRIVATE)?;
            let key = private(rewrapped.as_bytes(), fingerprint)?;
            assert!(protected(&key));
            assert!(sign(&key, PASS, b"test message\n").is_err());
            assert!(
                verify(
                    &[public(material.public.as_bytes(), fingerprint)?],
                    &sign(&key, NEW, b"test message\n")?
                )?
                .contains(fingerprint)
            );
            let encrypted = encrypt(
                &[key.to_public_key()],
                b"test message\n",
                Policy::HybridOnly,
            )?;
            assert_eq!(
                decrypt(&key, NEW, encrypted.as_bytes(), 100)?.as_slice(),
                b"test message\n"
            );
            assert_eq!(call("attribute-copy", i, PUBLIC)?.as_str(), material.public);
            let snapshot = BASE64_STANDARD.encode(db.fingerprint);
            assert_eq!(
                call("gpg-read", i, &format!("{snapshot}\0Password"))?.as_str(),
                NEW
            );
            assert_eq!(
                call("gpg-read", i, &format!("{snapshot}\0{PRIVATE}"))?,
                rewrapped
            );
            let csv = dir.path().join(format!("{name}.csv"));
            keerust::vault::export_csv(
                &fs::read(&path)?,
                &mut keerust::keys::Factors {
                    password: Some("masterpw"),
                    rqkey: Some(rqkey),
                    ..Default::default()
                },
                &csv,
            )?;
            let csv = fs::read_to_string(csv)?;
            assert!(!csv.contains(PASS) && !csv.contains(NEW));

            let before = fs::read(&path)?;
            assert!(call("gpg-delete", i, "stale\0").is_err());
            assert_eq!(fs::read(&path)?, before);
            let deleted = call("gpg-delete", i, &format!("{snapshot}\0"))?;
            let db = decode(&path, deleted.as_bytes())?;
            assert_eq!(call("open", 0, "")?, deleted);
            let remaining = keys(&db)?;
            assert_eq!(remaining.len(), 1, "{name}");
            assert_eq!(remaining[0].1.fingerprint, second.key.fingerprint);
            assert_eq!(call("copy", remaining[0].0, "Password")?.as_str(), PASS);
        }
        Ok(())
    }
}
