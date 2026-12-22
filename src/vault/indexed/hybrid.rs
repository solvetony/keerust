use super::*;
use pgp::{
    composed::{
        Deserializable, EncryptionCaps, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder,
        SignedSecretKey, SubkeyParamsBuilder,
    },
    crypto::{
        aead::AeadAlgorithm, hash::HashAlgorithm, public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    ser::Serialize,
    types::{KeyDetails, KeyVersion, Password},
};

fn generate() -> Result<SignedSecretKey> {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa87Ed448)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("KeeRust RQDBX 1.0".into())
        .feature_seipd_v2(true)
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::MlKem1024X448)
                .can_encrypt(EncryptionCaps::All)
                .build()?,
        )
        .build()?
        .generate(&mut rand10::rng())?;
    Ok(key)
}

fn validate(key: &SignedSecretKey) -> Result<()> {
    ensure!(
        key.primary_key.version() == KeyVersion::V6
            && key.primary_key.algorithm() == PublicKeyAlgorithm::MlDsa87Ed448
            && key.public_subkeys.is_empty()
            && key.secret_subkeys.len() == 1
            && key.secret_subkeys[0].key.version() == KeyVersion::V6
            && key.secret_subkeys[0].key.algorithm() == PublicKeyAlgorithm::MlKem1024X448,
        "Expected a Maximum hybrid OpenPGP v6 key"
    );
    key.verify_bindings()?;
    Ok(())
}

fn seal(key: &SignedSecretKey, pass: Password, root: &Key) -> Result<Vec<u8>> {
    validate(key)?;
    let public = key.to_public_key();
    let mut rng = rand10::rng();
    let mut message = MessageBuilder::from_reader("", root.as_slice()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        Default::default(),
    );
    message
        .sign_binary()
        .sign(&key.primary_key, pass, HashAlgorithm::Sha512);
    message.encrypt_to_key(&mut rng, &public.public_subkeys[0])?;
    Ok(message.to_vec(&mut rng)?)
}

fn open(key: &SignedSecretKey, pass: &Password, bytes: &[u8]) -> Result<Locked<32>> {
    validate(key)?;
    let mut message = Message::from_bytes(bytes)?.decrypt(pass, key)?;
    let mut root = Locked::new()?;
    message.read_exact(&mut *root)?;
    ensure!(message.read(&mut [0])? == 0, "Invalid vault root length");
    message.verify(&key.to_public_key().primary_key)?;
    Ok(root)
}

pub(super) const MAX_PART: usize = 64 * 1024;

pub(super) fn generate_file(file: &mut impl Write) -> Result<()> {
    let key = generate()?;
    let mut raw = Locked::<MAX_PART>::new()?;
    let mut cursor = Cursor::new(raw.as_mut_slice());
    key.to_writer(&mut cursor)?;
    let size = cursor.position() as usize;
    file.write_all(&raw[..size])?;
    Ok(())
}

fn external(f: &Factors) -> Result<SignedSecretKey> {
    let path = f
        .rqkey
        .as_deref()
        .context("Select the required external .rqkey file")?;
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Cannot open external key {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && (1..=MAX_PART as u64).contains(&meta.len()),
        "Invalid .rqkey file size"
    );
    let mut raw = Locked::<MAX_PART>::new()?;
    let bytes = &mut raw[..meta.len() as usize];
    file.read_exact(bytes)?;
    ensure!(
        file.read(&mut [0])? == 0,
        "External key changed while reading"
    );
    let mut keys = SignedSecretKey::from_bytes_many(&bytes[..])?;
    let key = keys.next().context("Missing external key")??;
    ensure!(keys.next().is_none(), "Unexpected additional key");
    Ok(key)
}

pub(super) fn directory(root: &Key, records: usize, f: &Factors) -> Result<locked::Pages> {
    let envelope = seal(&external(f)?, Password::empty(), root)?;
    ensure!(envelope.len() <= MAX_PART, "Hybrid envelope size");
    let mut bytes = locked::Pages::required(4 + envelope.len() + records * 37)?;
    let mut output = &mut bytes[..];
    output.write_all(&(envelope.len() as u32).to_le_bytes())?;
    output.write_all(&envelope)?;
    ensure!(output.len() == records * 37, "Hybrid key encoding");
    Ok(bytes)
}

pub(super) fn read_root(input: &mut &[u8], f: &Factors) -> Result<Locked<32>> {
    fn part<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(take(input)?) as usize;
        ensure!(
            (1..=MAX_PART).contains(&len) && len <= input.len(),
            "Invalid hybrid field length"
        );
        let (value, rest) = input.split_at(len);
        *input = rest;
        Ok(value)
    }
    open(&external(f)?, &Password::empty(), part(input)?)
        .context("Wrong external .rqkey file or damaged RQDBX envelope")
}

#[test]
fn hybrid_roundtrip() -> Result<()> {
    let key = generate()?;
    let root = Locked::random()?;
    let mut data = seal(&key, Password::empty(), &root)?;
    assert!(*open(&key, &Password::empty(), &data)? == *root);
    assert!(open(&generate()?, &Password::empty(), &data).is_err());
    let last = data.len() - 1;
    data[last] ^= 1;
    assert!(open(&key, &Password::empty(), &data).is_err());
    Ok(())
}

#[test]
fn external_directory_roundtrip() -> Result<()> {
    let mut file = tempfile::NamedTempFile::new()?;
    generate_file(&mut file)?;
    let f = Factors {
        rqkey: Some(file.path().to_owned()),
        ..Default::default()
    };
    let root = Locked::random()?;
    let data = directory(&root, 2, &f)?;
    let mut input = &data[..];
    assert!(*read_root(&mut input, &f)? == *root);
    assert_eq!(input.len(), 74);
    assert!(read_root(&mut &data[..8], &f).is_err());
    Ok(())
}
