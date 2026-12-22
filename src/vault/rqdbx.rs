use super::*;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

/// Argon2id UUID (KDBX 4).
const ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];
/// Argon2d UUID (KDBX 4).
const ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
/// KDBX 4.0 file version (`0x00040000`).
pub(super) const VERSION_40: u32 = 0x40000;
/// KDBX 4.1 file version (`0x00040001`).
pub(super) const VERSION_41: u32 = 0x40001;
type Mac256 = Hmac<Sha256>;

/// Argon2 variant used for the KDF dictionary.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgonKind {
    D,
    Id,
}

#[derive(Clone, Copy)]
pub(super) struct Cost {
    memory: u32,
    passes: u32,
    lanes: u32,
    kind: ArgonKind,
}
impl Cost {
    pub(super) const MAXIMUM: Self = Self {
        memory: 512 * 1024,
        passes: 3,
        lanes: 4,
        kind: ArgonKind::Id,
    };

    pub(super) fn maximum_salt(input: &[u8]) -> Result<Key> {
        let (_, salt) = Self::decode(input, 512)?;
        ensure!(
            input == Self::MAXIMUM.encode(&salt),
            "Expected Maximum hybrid with 512 MiB Argon2id"
        );
        Ok(salt)
    }

    pub(super) fn new(memory: Memory) -> Self {
        Self {
            memory: memory as u32 * 1024,
            passes: 3,
            lanes: 4,
            kind: ArgonKind::Id,
        }
    }
    pub(super) fn encode(self, salt: &Key) -> Vec<u8> {
        let mut buf = vec![0, 1];
        let mut item = |kind: u8, name: &str, value: &[u8]| {
            buf.push(kind);
            buf.extend((name.len() as u32).to_le_bytes());
            buf.extend(name.as_bytes());
            buf.extend((value.len() as u32).to_le_bytes());
            buf.extend(value);
        };
        let uuid = match self.kind {
            ArgonKind::D => ARGON2D,
            ArgonKind::Id => ARGON2ID,
        };
        item(0x42, "$UUID", &uuid);
        item(4, "V", &0x13u32.to_le_bytes());
        item(4, "P", &self.lanes.to_le_bytes());
        item(5, "M", &(u64::from(self.memory) * 1024).to_le_bytes());
        item(5, "I", &u64::from(self.passes).to_le_bytes());
        item(0x42, "S", salt);
        buf.push(0);
        buf
    }
    fn decode(mut bytes: &[u8], max_mib: u64) -> Result<(Self, Key)> {
        ensure!(take::<2>(&mut bytes)? == [0, 1], "dictionary version");
        let mut values = std::collections::HashMap::new();
        loop {
            let kind = take::<1>(&mut bytes)?[0];
            if kind == 0 {
                break;
            }
            let name = part(&mut bytes)?;
            let expected = match name {
                b"$UUID" | b"S" => 0x42,
                b"V" | b"P" => 4,
                b"M" | b"I" => 5,
                _ => bail!("unsupported KDF parameter"),
            };
            ensure!(
                expected == kind && values.insert(name, part(&mut bytes)?).is_none(),
                "invalid KDF parameter"
            );
        }
        ensure!(bytes.is_empty() && values.len() == 6, "incomplete KDF");
        let get = |k: &[u8]| values[k];
        let argon = match get(b"$UUID") {
            x if x == ARGON2ID => ArgonKind::Id,
            x if x == ARGON2D => ArgonKind::D,
            _ => bail!("requires Argon2d or Argon2id v1.3"),
        };
        ensure!(
            get(b"V") == 0x13u32.to_le_bytes(),
            "requires Argon2d or Argon2id v1.3"
        );
        let bytes = u64::from_le_bytes(get(b"M").try_into()?);
        let passes = u64::from_le_bytes(get(b"I").try_into()?);
        let lanes = u32::from_le_bytes(get(b"P").try_into()?);
        ensure!(
            bytes.is_multiple_of(1024)
                && (1024 * 1024..=max_mib * 1024 * 1024).contains(&bytes)
                && (1..=10).contains(&passes)
                && (1..=16).contains(&lanes),
            "Argon2 parameters outside limits"
        );
        Ok((
            Self {
                memory: (bytes / 1024) as u32,
                passes: passes as u32,
                lanes,
                kind: argon,
            },
            get(b"S").try_into()?,
        ))
    }
}
fn part<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = u32::from_le_bytes(take(data)?) as usize;
    ensure!(len <= data.len(), "truncated field");
    let (out, rest) = data.split_at(len);
    *data = rest;
    Ok(out)
}
pub(super) struct Keys {
    pub(super) aes: Locked<32>,
    base: Locked<64>,
}
impl Keys {
    pub(super) fn derive(f: &mut Factors, master: &Key, salt: &Key, cost: Cost) -> Result<Self> {
        Self::from_composite(Locked::copy(f.composite(salt)?)?, master, salt, cost)
    }

    fn kdbx4(
        f: &mut Factors,
        master: &Key,
        salt: &Key,
        cost: Cost,
        verify: Option<(&[u8], &Key)>,
    ) -> Result<Self> {
        let xml = f
            .file
            .map(crate::keys::keepassxc_xml)
            .transpose()?
            .flatten();
        let response = f.challenge(salt)?;
        let derive = |file| {
            let composite = Locked::copy(f.composite_with(file, response.as_deref())?)?;
            Self::from_composite(composite, master, salt, cost)
        };
        let keys = derive(xml.as_deref())?;
        let Some((header, tag)) = verify else {
            return Ok(keys);
        };
        let valid = |keys: &Self| keys.mac(u64::MAX, header).verify_slice(tag).is_ok();
        if valid(&keys) {
            return Ok(keys);
        }
        // Earlier KeeRust releases hashed some valid XML files as arbitrary bytes.
        if let (Some(xml), Some(bytes)) = (xml.as_deref(), f.file)
            && *xml != crate::keys::file_key(bytes)
        {
            let original = derive(None)?;
            if valid(&original) {
                return Ok(original);
            }
        }
        bail!("invalid factors or header")
    }

    fn from_composite(composite: Locked<32>, master: &Key, salt: &Key, cost: Cost) -> Result<Self> {
        let params = Params::new(cost.memory, cost.passes, cost.lanes, Some(32))
            .map_err(|_| anyhow::anyhow!("invalid Argon2 profile"))?;
        let blocks = params.block_count();
        let mut pages = locked::Pages::scratch(blocks * size_of::<Block>())?;
        let ptr = pages.as_mut_ptr().cast::<Block>();
        ensure!(ptr.is_aligned(), "Argon2 workspace alignment");
        // SAFETY: The exclusive mapping holds exactly blocks initialized 1 KiB integer arrays.
        let workspace = unsafe {
            for i in 0..blocks {
                ptr.add(i).write(Block::new());
            }
            std::slice::from_raw_parts_mut(ptr, blocks)
        };
        let mut t = Locked::<32>::new()?;
        let algorithm = match cost.kind {
            ArgonKind::D => Algorithm::Argon2d,
            ArgonKind::Id => Algorithm::Argon2id,
        };
        Argon2::new(algorithm, Version::V0x13, params)
            .hash_password_into_with_memory(&*composite, salt, &mut *t, workspace)
            .map_err(|_| anyhow::anyhow!("Argon2 failed"))?;
        drop(composite);
        drop(pages);
        Ok(Self {
            aes: Locked::copy(Zeroizing::new(
                Sha256::new()
                    .chain_update(master)
                    .chain_update(t.as_slice())
                    .finalize()
                    .into(),
            ))?,
            base: Locked::copy(Zeroizing::new(
                Sha512::new()
                    .chain_update(master)
                    .chain_update(t.as_slice())
                    .chain_update([1])
                    .finalize()
                    .into(),
            ))?,
        })
    }
    fn mac(&self, i: u64, bytes: &[u8]) -> Mac256 {
        let key = Zeroizing::new(<[u8; 64]>::from(
            Sha512::new()
                .chain_update(i.to_le_bytes())
                .chain_update(self.base.as_slice())
                .finalize(),
        ));
        let mut mac = Mac256::new_from_slice(&*key).expect("fixed HMAC key");
        if i != u64::MAX {
            mac.update(&i.to_le_bytes());
            mac.update(&(bytes.len() as u32).to_le_bytes());
        }
        mac.update(bytes);
        mac
    }
}
pub(super) fn open(data: &[u8], f: &mut Factors) -> Result<Vault<'static>> {
    let (mut vault, keys, body) = open_header(data, f)?;
    let mut ciphertext = Vec::with_capacity(body.len());
    let mut body = body;
    for i in 0u64.. {
        let tag = take::<32>(&mut body)?;
        let block = part(&mut body)?;
        check_block(&keys, i, block, &tag)?;
        if block.is_empty() {
            ensure!(body.is_empty(), "trailing bytes");
            break;
        }
        ciphertext.extend_from_slice(block);
    }
    vault.key = keys.aes;
    vault.body = Body::Memory(ciphertext);
    Ok(vault)
}

fn check_block(keys: &Keys, index: u64, block: &[u8], tag: &Key) -> Result<()> {
    keys.mac(index, block)
        .verify_slice(tag)
        .map_err(|_| anyhow::anyhow!("block authentication failed"))
}

fn open_header<'a>(data: &'a [u8], f: &mut Factors) -> Result<(Vault<'static>, Keys, &'a [u8])> {
    let mut body = &data[12..];
    let mut fields = [None; 12];
    loop {
        let id = take::<1>(&mut body)?[0] as usize;
        let value = part(&mut body)?;
        ensure!(
            matches!(id, 0 | 2 | 3 | 4 | 7 | 11) && fields[id].replace(value).is_none(),
            "unsupported header field"
        );
        if id == 0 {
            ensure!(value == b"\r\n\r\n", "header terminator");
            break;
        }
    }
    let get = |i: usize| fields[i].ok_or_else(|| anyhow::anyhow!("missing header field"));
    let header = &data[..data.len() - body.len()];
    ensure!(hash(header) == take::<32>(&mut body)?, "header digest");
    let expected = take::<32>(&mut body)?;
    let outer = OuterCipher::from_uuid(get(2)?)?;
    let gzip = u32::from_le_bytes(get(3)?.try_into()?);
    ensure!(gzip < 2, "compression");
    let iv = get(7)?;
    ensure!(iv.len() == outer.iv_len(), "iv length");
    let (cost, salt) = Cost::decode(get(11)?, 256)?;
    let keys = Keys::kdbx4(
        f,
        get(4)?.try_into()?,
        &salt,
        cost,
        Some((header, &expected)),
    )?;
    Ok((
        Vault {
            indexed: None,
            body: Body::Slice(&[]),
            key: Locked::new()?,
            iv: Zeroizing::new(iv.to_vec()),
            outer,
            gzip: gzip == 1,
            modern: Some(cost),
            rounds: 1_000_000,
            keepassx_xml: false,
            stream: Locked::new()?,
            header: [0; 32],
            start: [0; 32],
        },
        keys,
        body,
    ))
}

// Used only after the private staged file has passed a complete block authentication pass.
pub(super) struct CiphertextReader<R> {
    input: R,
    remaining: u32,
    done: bool,
}

impl<R> CiphertextReader<R> {
    pub(super) fn new(input: R) -> Self {
        Self {
            input,
            remaining: 0,
            done: false,
        }
    }
}

impl<R: Read> Read for CiphertextReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.done || bytes.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut header = [0; 36];
            self.input.read_exact(&mut header)?;
            self.remaining = u32::from_le_bytes(header[32..].try_into().expect("block length"));
            if self.remaining == 0 {
                self.done = true;
                return Ok(0);
            }
        }
        let n = bytes.len().min(self.remaining as usize);
        self.input.read_exact(&mut bytes[..n])?;
        self.remaining -= n as u32;
        Ok(n)
    }
}
pub(super) fn field(w: &mut dyn Write, id: u8, data: &[u8]) -> Result<()> {
    w.write_all(&[id])?;
    w.write_all(&(data.len() as u32).to_le_bytes())?;
    w.write_all(data)?;
    Ok(())
}
pub(super) fn cipher(secret: &[u8]) -> FieldCipher {
    let digest = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(secret)));
    let key = crate::gpu::active()
        .then(|| Zeroizing::new(digest[..44].try_into().expect("fixed key and nonce")));
    let cpu = Box::new(
        chacha20::ChaCha20::new_from_slices(&digest[..32], &digest[32..44])
            .expect("fixed ChaCha key and nonce"),
    );
    FieldCipher::Modern { cpu, key }
}
pub(super) fn inner(
    input: &mut dyn Read,
    mut binary: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<Inner> {
    let mut key = None;
    let mut algo = false;
    let mut blobs = std::collections::HashMap::new();
    let mut budget = MAX_ATTACHMENTS + LIMIT;
    let mut remaining = MAX_ATTACHMENTS;
    loop {
        let mut h = [0; 5];
        input.read_exact(&mut h)?;
        let n = u32::from_le_bytes(h[1..].try_into()?) as usize;
        ensure!(
            n + 5 <= budget
                && match h[0] {
                    0 => n == 0,
                    1 => n == 4,
                    2 => n == 64,
                    3 => (1..=remaining + 1).contains(&n),
                    _ => false,
                },
            "inner header size"
        );
        budget -= n + 5;
        let mut bytes = locked::Pages::scratch(n)?;
        input.read_exact(&mut bytes)?;
        match h[0] {
            0 if n == 0 => break,
            1 if !algo && *bytes == 3u32.to_le_bytes() => algo = true,
            2 if key.is_none() && n == 64 => key = Some(cipher(&bytes)),
            3 if n > 0 && bytes[0] <= 1 => {
                remaining -= n - 1;
                let i = blobs.len();
                binary(i, &bytes[1..])?;
                blobs.insert(i.to_string().into_bytes(), (i, hash(&bytes[1..])));
            }
            _ => bail!("unsupported inner field"),
        }
    }
    ensure!(algo, "missing stream algorithm");
    Ok(Inner {
        cipher: key.ok_or_else(|| anyhow::anyhow!("missing inner key"))?,
        blobs,
        modern: true,
    })
}
pub(super) fn attachment(w: &mut dyn Write, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_ATTACHMENTS, "attachment limit");
    w.write_all(&[3])?;
    w.write_all(&((bytes.len() + 1) as u32).to_le_bytes())?;
    w.write_all(&[1])?;
    w.write_all(bytes)?;
    Ok(())
}
pub(super) fn time_value(text: &str, to_modern: bool) -> Result<String> {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    const EPOCH: i64 = 62135596800;
    if to_modern {
        let dt = OffsetDateTime::parse(text, &Rfc3339)?;
        ensure!(dt.nanosecond() == 0, "subsecond precision unsupported");
        Ok(B64.encode((dt.unix_timestamp() + EPOCH).to_le_bytes()))
    } else {
        let seconds = i64::from_le_bytes(B64.decode(text)?.as_slice().try_into()?);
        ensure!(seconds >= 0, "invalid time");
        Ok(OffsetDateTime::from_unix_timestamp(seconds - EPOCH)?.format(&Rfc3339)?)
    }
}
pub(super) fn stage(
    db: Option<&Vault>,
    f: &mut Factors,
    path: &Path,
    cost: Cost,
    change: Option<Change>,
) -> Result<(Info, tempfile::NamedTempFile)> {
    stage_with_progress(db, f, path, cost, change, &mut |_| Ok(()))
}

pub(super) fn stage_with_progress(
    db: Option<&Vault>,
    f: &mut Factors,
    path: &Path,
    cost: Cost,
    change: Option<Change>,
    progress: &mut dyn FnMut(u8) -> Result<()>,
) -> Result<(Info, tempfile::NamedTempFile)> {
    let compare = change.is_none();
    let (edit, remove) = match change {
        Some(Change::Edit(e)) => (Some(e), None),
        Some(Change::Remove(index)) => (None, Some(index)),
        None => (None, None),
    };
    let verify = edit.as_ref().map(|e| (e.index, e.field, e.value));
    let iv = rand::random();
    let key = Locked::random()?;
    let stream = Locked::<64>::random()?;
    let mut ciphertext = ciphertext_spool(path);
    let enc = Encoder::new(
        BufWriter::with_capacity(64 * 1024, &mut ciphertext),
        &key,
        iv,
        None,
    )?;
    let mut gz = GzEncoder::new(enc, Compression::default());
    field(&mut gz, 1, &3u32.to_le_bytes())?;
    field(&mut gz, 2, &*stream)?;
    if let Some(db) = db {
        if db.modern.is_some() {
            inner(&mut db.reader()?, |_, bytes| attachment(&mut gz, bytes))?;
        } else {
            scan_xml(
                db.reader()?,
                Some(db.header),
                Inner::legacy(&db.stream),
                Mode::Extract(&mut gz),
                |_| Ok(()),
                std::io::sink(),
                None,
            )?;
        }
    }
    field(&mut gz, 0, &[])?;
    let info = if let Some(db) = db {
        db.scan_mode(
            if compare {
                Mode::Strict
            } else {
                Mode::Fields(Scope {
                    remove,
                    ..Default::default()
                })
            },
            |_| Ok(()),
            &mut gz,
            Some(Output {
                header: None,
                stream: cipher(&*stream),
                edit,
                legacy_source: None,
            }),
        )?
    } else {
        let id = B64.encode(rand::random::<[u8; 16]>());
        write!(
            gz,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><Generator>KeeRust</Generator><DatabaseName></DatabaseName><MemoryProtection><ProtectPassword>True</ProtectPassword></MemoryProtection></Meta><Root><Group><UUID>{id}</UUID><Name>Root</Name></Group><DeletedObjects/></Root></KeePassFile>"
        )?;
        Info {
            groups: vec!["Root".into()],
            ..Info::default()
        }
    };
    gz.finish()?.finish()?;
    let staging = Vault {
        indexed: None,
        body: Body::from_spool(ciphertext)?,
        key,
        iv: Zeroizing::new(iv.to_vec()),
        outer: OuterCipher::Aes,
        gzip: true,
        modern: Some(cost),
        rounds: 1_000_000,
        keepassx_xml: false,
        stream: Locked::new()?,
        header: [0; 32],
        start: [0; 32],
    };
    progress(50)?;
    let (tmp, reopened) = indexed::pack(&staging, f, path)?;
    progress(75)?;
    let checked = if let Some((index, field, expected)) = verify {
        reopened.scoped(
            Scope {
                index: Some(index),
                fields: &[field],
                ..Default::default()
            },
            |_, entry| {
                ensure!(
                    entry.fields.len() == 1 && entry.field(field) == expected,
                    "edit verification failed"
                );
                Ok(())
            },
        )?
    } else if remove.is_some() {
        reopened.scoped(Scope::default(), |_, _| Ok(()))?
    } else {
        reopened.scan(false, |_| Ok(()), std::io::sink(), None)?
    };
    ensure!(checked == info, "round trip mismatch");
    if compare && let Some(source) = db {
        ensure!(
            source.fingerprint()? == reopened.fingerprint()?,
            "logical contents changed during migration"
        );
    }
    drop(reopened);
    Ok((info, tmp))
}

/// Write a KDBX 4.x file from an optional source vault.
///
/// `version` must be [`VERSION_40`] (KDBX 4.0) or [`VERSION_41`] (KDBX 4.1).
/// The outer container is identical; the file version field records the target.
///
/// # Errors
///
/// Returns an error when `version` is not a supported KDBX 4 release, when
/// factors do not unlock `db`, when the payload cannot be built, when the
/// destination cannot be written, or when the staged file fails verification.
pub(super) fn stage_kdbx4(
    db: Option<&Vault>,
    f: &mut Factors,
    path: &Path,
    cost: Cost,
    version: u32,
) -> Result<(Info, tempfile::NamedTempFile)> {
    ensure!(
        matches!(version, VERSION_40 | VERSION_41),
        "unsupported KDBX 4 version"
    );
    let master: Key = rand::random();
    let salt: Key = rand::random();
    let keys = Keys::kdbx4(f, &master, &salt, cost, None)?;
    let iv: [u8; 16] = rand::random();
    let stream = Locked::<64>::random()?;
    let mut header = vec![3, 217, 162, 154, 103, 251, 75, 181];
    header.extend_from_slice(&version.to_le_bytes());
    field(&mut header, 2, OuterCipher::Aes.uuid())?;
    field(&mut header, 3, &1u32.to_le_bytes())?;
    field(&mut header, 4, &master)?;
    field(&mut header, 7, &iv)?;
    field(&mut header, 11, &cost.encode(&salt))?;
    field(&mut header, 0, b"\r\n\r\n")?;
    let mut tmp = temporary(path)?;
    let mut output = BufWriter::with_capacity(64 * 1024, &mut tmp);
    output.write_all(&header)?;
    output.write_all(&hash(&header))?;
    output.write_all(&keys.mac(u64::MAX, &header).finalize().into_bytes())?;
    let mut blocks = AuthenticatedWriter {
        output,
        keys: &keys,
        index: 0,
    };
    // The encoder writes one AES block at a time; aggregate into KDBX blocks.
    let mut ciphertext = BufWriter::with_capacity(4096, &mut blocks);
    let enc = Encoder::new(&mut ciphertext, &keys.aes, iv, None)?;
    let mut gz = GzEncoder::new(enc, Compression::default());
    field(&mut gz, 1, &3u32.to_le_bytes())?;
    field(&mut gz, 2, &*stream)?;
    if let Some(db) = db {
        if db.modern.is_some() {
            inner(&mut db.reader()?, |_, bytes| attachment(&mut gz, bytes))?;
        } else {
            scan_xml(
                db.reader()?,
                Some(db.header),
                Inner::legacy(&db.stream),
                Mode::Extract(&mut gz),
                |_| Ok(()),
                std::io::sink(),
                None,
            )?;
        }
    }
    field(&mut gz, 0, &[])?;
    let info = if let Some(db) = db {
        db.scan_mode(
            Mode::Strict,
            |_| Ok(()),
            &mut gz,
            Some(Output {
                header: None,
                stream: cipher(&*stream),
                edit: None,
                legacy_source: None,
            }),
        )?
    } else {
        let id = B64.encode(rand::random::<[u8; 16]>());
        write!(
            gz,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><Generator>KeeRust</Generator><DatabaseName></DatabaseName><MemoryProtection><ProtectPassword>True</ProtectPassword></MemoryProtection></Meta><Root><Group><UUID>{id}</UUID><Name>Root</Name></Group><DeletedObjects/></Root></KeePassFile>"
        )?;
        Info {
            groups: vec!["Root".into()],
            ..Info::default()
        }
    };
    gz.finish()?.finish()?;

    drop(ciphertext);
    blocks.block(&[])?;
    blocks.flush()?;
    drop(blocks);
    tmp.as_file().sync_all()?;
    limits::validate(&header, tmp.as_file().metadata()?.len())?;
    let file = tmp.reopen()?;
    let mut input = BufReader::with_capacity(64 * 1024, &file);
    let mut prefix = vec![0; header.len() + 64];
    input.read_exact(&mut prefix)?;
    ensure!(prefix[..header.len()] == header, "staged header changed");
    let (mut reopened, keys, rest) = open_header(&prefix, f)?;
    ensure!(rest.is_empty(), "invalid staged header length");
    let mut size = 0;
    let mut block = [0; 4096];
    for index in 0u64.. {
        let tag = take(&mut input)?;
        let len = u32::from_le_bytes(take(&mut input)?) as usize;
        ensure!(len <= block.len(), "invalid staged block size");
        input.read_exact(&mut block[..len])?;
        check_block(&keys, index, &block[..len], &tag)?;
        if len == 0 {
            ensure!(input.read(&mut block[..1])? == 0, "trailing bytes");
            break;
        }
        size += len as u64;
    }
    reopened.key = keys.aes;
    reopened.body = Body::FramedFile(file, prefix.len() as u64, size);
    let checked = reopened.scan(false, |_| Ok(()), std::io::sink(), None)?;
    ensure!(checked == info, "kdbx4 round trip mismatch");
    drop(reopened);
    Ok((info, tmp))
}

struct AuthenticatedWriter<'a, W> {
    output: W,
    keys: &'a Keys,
    index: u64,
}

impl<W: Write> AuthenticatedWriter<'_, W> {
    fn block(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.output
            .write_all(&self.keys.mac(self.index, bytes).finalize().into_bytes())?;
        self.output.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.output.write_all(bytes)?;
        self.index += 1;
        Ok(())
    }
}

impl<W: Write> Write for AuthenticatedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        for chunk in bytes.chunks(4096) {
            self.block(chunk)?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

#[test]
fn maximum_profile_is_exact_and_separate_from_kdbx() -> Result<()> {
    let salt = [17; 32];
    let profile = Cost::MAXIMUM;
    let encoded = profile.encode(&salt);
    assert_eq!(Cost::maximum_salt(&encoded)?, salt);
    assert!(Cost::decode(&encoded, 256).is_err());
    for other in [
        Cost::new(Memory::MiB256),
        Cost {
            kind: ArgonKind::D,
            ..profile
        },
        Cost {
            passes: 1,
            ..profile
        },
        Cost {
            lanes: 1,
            ..profile
        },
        Cost {
            memory: 1024 * 1024,
            ..profile
        },
    ] {
        assert!(Cost::maximum_salt(&other.encode(&salt)).is_err());
    }
    Ok(())
}
