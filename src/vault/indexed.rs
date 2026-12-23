use super::*;
use anyhow::Context;
use hmac::{Hmac, Mac};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::{Connection, OpenFlags, params};
use std::io::Cursor;

mod hybrid;
pub mod rqkey_image;
mod xml;
const MAGIC: &[u8] = b"RQDBX\x01\x00E";

pub fn rqkey_path(path: &Path) -> std::path::PathBuf {
    path.with_extension("rqkey")
}

pub(super) fn create(
    db: Option<&Vault>,
    f: &mut Factors,
    path: &Path,
    change: Option<Change>,
    source: Option<&[u8]>,
    progress: &mut dyn FnMut(u8) -> Result<()>,
) -> Result<Info> {
    let dest = rqkey_path(path);
    ensure!(
        source.is_some() || !path.try_exists()?,
        "destination exists"
    );
    ensure!(
        dest != path && !dest.try_exists()?,
        "Choose a database name with an unused .rqkey path: {}",
        dest.display()
    );
    let mut key = temporary(path)?;
    hybrid::generate_file(&mut key)?;
    key.as_file().sync_all()?;
    let previous = f.rqkey.replace(key.path().to_owned());
    let staged = rqdbx::stage_with_progress(db, f, path, rqdbx::Cost::MAXIMUM, change, progress);
    f.rqkey = previous;
    let (info, tmp) = staged?;
    let directory = writer_lock(path)?;
    if let Some(original) = source {
        ensure!(
            limits::matches_snapshot(path, original)?,
            "Database changed. Reopen it first."
        );
    }
    // Publish the verified key first. Never remove a potentially replaced sidecar on error.
    key.persist_noclobber(&dest)
        .context("Cannot save external .rqkey file")?;
    directory.sync_all()?;
    let saved = if source.is_some() {
        tmp.persist(path)
    } else {
        tmp.persist_noclobber(path)
    };
    saved.with_context(|| {
        format!(
            "Database not saved. External key created at {}",
            dest.display()
        )
    })?;
    f.rqkey = Some(dest);
    directory.sync_all()?;
    Ok(info)
}
const SCHEMA: &str = "CREATE TABLE records(id INTEGER PRIMARY KEY,body BLOB NOT NULL)";
const MAX_RECORDS: usize = 65536;
const META: u8 = 1;
const ENTRY: u8 = 2;
const BLOB: u8 = 3;
const END: u8 = 4;
const DELETED: u8 = 5;

pub fn is_indexed(data: &[u8]) -> bool {
    data.starts_with(b"SQLite format 3\0") && data.get(68..72) == Some(b"RQD1")
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Record {
    kind: u8,
    length: u32,
    revision: Key,
}

impl Record {
    fn new(kind: u8) -> Self {
        Self {
            kind,
            length: 0,
            revision: rand::random(),
        }
    }
    fn key(&self, root: &Key) -> Result<LessSafeKey> {
        let mut mac = Hmac::<Sha256>::new_from_slice(root)?;
        mac.update(b"RQDBX 1.0/indexed/key");
        mac.update(&[self.kind]);
        mac.update(&self.revision);
        let key = Locked::copy(Zeroizing::new(Key::from(mac.finalize().into_bytes())))?;
        Ok(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &*key).map_err(|_| anyhow::anyhow!("invalid key"))?,
        ))
    }
    fn seal(&self, root: &Key, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; 12] = rand::random();
        let mut body = Zeroizing::new(plain.to_vec());
        self.key(root)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut *body,
            )
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        body.extend_from_slice(&nonce);
        Ok(std::mem::take(&mut *body))
    }
    fn open(&self, root: &Key, aad: &[u8], data: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        let mut body = Zeroizing::new(data);
        let len = self.open_in_place(root, aad, &mut body)?;
        body.truncate(len);
        Ok(body)
    }
    fn open_in_place(&self, root: &Key, aad: &[u8], body: &mut [u8]) -> Result<usize> {
        ensure!(body.len() >= 28, "short record");
        let n = body.len() - 12;
        let nonce =
            Nonce::try_assume_unique_for_key(&body[n..]).map_err(|_| anyhow::anyhow!("nonce"))?;
        let len = self
            .key(root)?
            .open_in_place(nonce, Aad::from(aad), &mut body[..n])
            .map_err(|_| anyhow::anyhow!("record authentication failed"))?
            .len();
        Ok(len)
    }
}

pub(super) struct Store {
    db: Connection,
    root: Locked<32>,
    records: Vec<Record>,
    cost: rqdbx::Cost,
}

fn configure(db: &Connection) -> Result<()> {
    db.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
        false,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cell_size_check=ON; PRAGMA secure_delete=ON;")?;
    Ok(())
}

fn record_limit(kind: u8) -> usize {
    if kind == BLOB {
        MAX_ATTACHMENTS
    } else {
        LIMIT + 64
    }
}

fn fetch(db: &Connection, id: usize, kind: u8) -> Result<Vec<u8>> {
    Ok(db.query_row(
        "SELECT body FROM records WHERE id=? AND length(body)<=?",
        params![id, record_limit(kind) + 64],
        |row| row.get(0),
    )?)
}

impl Store {
    fn unlock(db: Connection, f: &mut Factors) -> Result<Self> {
        let schema: Vec<String> = db
            .prepare("SELECT sql FROM sqlite_schema LIMIT 2")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        ensure!(schema == [SCHEMA], "invalid RQDBX schema");
        let buf = fetch(&db, 0, 0)?;
        let mut bytes = buf.as_slice();
        ensure!(
            take::<8>(&mut bytes)? == MAGIC,
            "Unsupported RQDBX layout. Upgrade the original KDBX file with this version of KeeRust."
        );
        let master = take(&mut bytes)?;
        let len = u32::from_le_bytes(take(&mut bytes)?) as usize;
        ensure!(len <= 512 && len <= bytes.len(), "KDF header");
        let salt = rqdbx::Cost::maximum_salt(&bytes[..len])?;
        let cost = rqdbx::Cost::MAXIMUM;
        bytes = &bytes[len..];
        let header = buf[..buf.len() - bytes.len()].to_vec();
        let kek = rqdbx::Keys::derive(f, &master, &salt, cost)?.aes;
        let directory = Record {
            kind: 0,
            length: 0,
            revision: take(&mut bytes)?,
        };
        ensure!(
            bytes.len() <= 37 * MAX_RECORDS + hybrid::MAX_PART + 32,
            "Oversized directory"
        );
        let mut opened = locked::Pages::required(bytes.len())?;
        opened.copy_from_slice(bytes);
        let len = directory
            .open_in_place(&kek, &header, &mut opened)
            .context("Cannot authenticate the RQDBX database header. Check the password, key file and YubiKey slot used for the upgrade. The file may also be damaged.")?;
        let mut manifest = &opened[..len];
        let root = hybrid::read_root(&mut manifest, f)?;
        ensure!(
            manifest.len().is_multiple_of(37) && manifest.len() <= 37 * MAX_RECORDS,
            "invalid directory"
        );
        let mut records = Vec::new();
        let mut end = false;
        for item in manifest.as_chunks::<37>().0 {
            let kind = item[0];
            ensure!(
                matches!(
                    (end, kind),
                    (false, BLOB | END) | (true, META | ENTRY | DELETED)
                ),
                "invalid record kind"
            );
            end |= kind == END;
            records.push(Record {
                kind,
                length: u32::from_le_bytes(item[1..5].try_into()?),
                revision: item[5..].try_into()?,
            });
        }
        ensure!(end, "missing metadata");
        Ok(Self {
            db,
            root,
            records,
            cost,
        })
    }

    fn save_directory(&self, master: Key, salt: Key, kek: &Key, f: &Factors) -> Result<()> {
        ensure!(self.records.len() <= MAX_RECORDS, "too many records");
        let xml_size: u64 = self
            .records
            .iter()
            .map(|r| match r.kind {
                ENTRY => u64::from(r.length.saturating_sub(64)),
                META => u64::from(r.length),
                _ => 0,
            })
            .sum();
        ensure!(xml_size <= MAX_XML as u64, "XML size limit");
        let mut bytes = hybrid::directory(&self.root, self.records.len(), f)?;
        let start = bytes.len() - 37 * self.records.len();
        for (item, record) in bytes[start..]
            .as_chunks_mut::<37>()
            .0
            .iter_mut()
            .zip(&self.records)
        {
            item[0] = record.kind;
            item[1..5].copy_from_slice(&record.length.to_le_bytes());
            item[5..].copy_from_slice(&record.revision);
        }
        let dir = Record::new(0);
        let mut buf = MAGIC.to_vec();
        buf.extend_from_slice(&master);
        let kdf = self.cost.encode(&salt);
        buf.extend_from_slice(&(kdf.len() as u32).to_le_bytes());
        buf.extend(kdf);
        let nonce: [u8; 12] = rand::random();
        let tag = dir
            .key(kek)?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(buf.as_slice()),
                &mut bytes,
            )
            .map_err(|_| anyhow::anyhow!("Directory encryption failed"))?;
        buf.extend_from_slice(&dir.revision);
        buf.extend_from_slice(&bytes);
        buf.extend_from_slice(tag.as_ref());
        buf.extend_from_slice(&nonce);
        self.db
            .execute("INSERT OR REPLACE INTO records VALUES(0,?)", [buf])?;
        Ok(())
    }

    fn write(&mut self, i: usize, kind: u8, plain: &[u8]) -> Result<()> {
        ensure!(
            i < MAX_RECORDS && plain.len() <= record_limit(kind),
            "record limit"
        );
        let mut rec = Record::new(kind);
        rec.length = plain.len().try_into()?;
        let encrypted = rec.seal(&self.root, &(i as u64).to_le_bytes(), plain)?;
        self.db.execute(
            "INSERT OR REPLACE INTO records VALUES(?,?)",
            params![i + 1, encrypted],
        )?;
        if i == self.records.len() {
            self.records.push(rec)
        } else {
            self.records[i] = rec
        }
        Ok(())
    }

    fn push(&mut self, kind: u8, plain: &[u8]) -> Result<()> {
        self.write(self.records.len(), kind, plain)
    }

    fn load(&self, i: usize) -> Result<Zeroizing<Vec<u8>>> {
        let data = self.records[i]
            .open(
                &self.root,
                &(i as u64).to_le_bytes(),
                fetch(&self.db, i + 1, self.records[i].kind)?,
            )
            .with_context(|| {
                format!(
                    "RQDBX record {} could not be authenticated. The database header was verified.",
                    i + 1
                )
            })?;
        ensure!(
            data.len() == self.records[i].length as usize,
            "record length"
        );
        Ok(data)
    }

    fn entry(&self, index: usize) -> Result<usize> {
        self.records
            .iter()
            .enumerate()
            .filter(|(_, r)| r.kind == ENTRY)
            .nth(index)
            .map(|(i, _)| i)
            .context("entry missing")
    }

    fn vault(self) -> Result<Vault<'static>> {
        Ok(Vault {
            modern: Some(self.cost),
            indexed: Some(self),
            body: Body::Slice(&[]),
            key: Locked::new()?,
            iv: Zeroizing::new(vec![0; 16]),
            outer: OuterCipher::Aes,
            stream: Locked::new()?,
            start: [0; 32],
            header: [0; 32],
            rounds: 1_000_000,
            keepassx_xml: false,
            gzip: false,
        })
    }

    fn at(path: &Path, f: &mut Factors, write: bool) -> Result<Self> {
        // Resolve symlinks so SQLITE_OPEN_NOFOLLOW does not reject the target
        // (error 1550, SQLITE_CANTOPEN_SYMLINK) when the user opens via a link.
        let path = std::fs::canonicalize(path)?;
        let mut file = std::fs::File::open(&path)?;
        let mut header = [0; 100];
        file.read_exact(&mut header)?;
        validate(&header, file.metadata()?.len())?;
        let flags = if write {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let db = Connection::open_with_flags(&path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        configure(&db)?;
        db.execute_batch(if write { "BEGIN IMMEDIATE" } else { "BEGIN" })?;
        Self::unlock(db, f)
    }
}

fn validate(data: &[u8], size: u64) -> Result<()> {
    limits::indexed_size(size)?;
    ensure!(
        is_indexed(data)
            && data.get(16..21) == Some(&[16, 0, 1, 1, 0])
            && size == u32::from_be_bytes(data[28..32].try_into()?) as u64 * 4096,
        "invalid indexed file"
    );
    Ok(())
}

pub(super) fn open(data: &[u8], f: &mut Factors) -> Result<Vault<'static>> {
    validate(data, data.len() as u64)?;
    let mut db = Connection::open_in_memory()?;
    let size = i32::try_from(data.len()).context("SQLite allocation size")?;
    // SAFETY: The fresh SQLite allocation fits the entire copy and transfers once to OwnedData.
    let owned = unsafe {
        let ptr = std::ptr::NonNull::new(rusqlite::ffi::sqlite3_malloc(size).cast::<u8>())
            .context("SQLite allocation")?;
        ptr.as_ptr()
            .copy_from_nonoverlapping(data.as_ptr(), data.len());
        rusqlite::serialize::OwnedData::from_raw_nonnull(ptr, data.len())
    };
    db.deserialize(rusqlite::MAIN_DB, owned, true)?;
    configure(&db)?;
    Store::unlock(db, f)?.vault()
}

pub(super) fn pack(
    src: &Vault,
    f: &mut Factors,
    path: &Path,
) -> Result<(tempfile::NamedTempFile, Vault<'static>)> {
    let tmp = temporary(path)?;
    let db = Connection::open(tmp.path())?;
    configure(&db)?;
    db.execute_batch("PRAGMA page_size=4096; PRAGMA application_id=0x52514431; BEGIN IMMEDIATE;")?;
    db.execute_batch(SCHEMA)?;
    let mut store = Store {
        db,
        root: Locked::random()?,
        cost: rqdbx::Cost::MAXIMUM,
        records: Vec::new(),
    };
    store.split(src)?;
    let reopened = store.commit(f)?.vault()?;
    tmp.as_file().sync_all()?;
    limits::indexed_size(tmp.as_file().metadata()?.len())?;
    Ok((tmp, reopened))
}

impl Store {
    fn commit(self, f: &mut Factors) -> Result<Self> {
        let master = rand::random();
        let salt = rand::random();
        let kek = rqdbx::Keys::derive(f, &master, &salt, self.cost)?.aes;
        self.save_directory(master, salt, &kek, f)?;
        let check = Self::unlock(self.db, f)?;
        ensure!(
            *check.root == *self.root && check.records == self.records,
            "directory verification failed"
        );
        let pages: u64 = check
            .db
            .query_row("PRAGMA page_count", [], |row| row.get(0))?;
        limits::indexed_size(pages * 4096)?;
        check.db.execute_batch("COMMIT")?;
        Ok(check)
    }
}

pub fn read_field_at(
    path: &Path,
    f: &mut Factors,
    index: usize,
    name: &str,
) -> Result<Zeroizing<String>> {
    Store::at(path, f, false)?.read(index, name, &[])
}

pub fn edit_field_at(path: &Path, f: &mut Factors, edit: Edit) -> Result<()> {
    edit_fields_at(path, f, edit.index, &[(edit.field, edit.value)])
}

pub fn edit_fields_at(
    path: &Path,
    f: &mut Factors,
    index: usize,
    changes: &[(&str, &str)],
) -> Result<()> {
    ensure!(!changes.is_empty(), "no changes");
    let _directory = super::writer_lock(path)?;
    let mut store = Store::at(path, f, true)?;
    for &(field, value) in changes {
        store.edit(Edit {
            index,
            field,
            value,
        })?;
    }
    store.commit(f).map(drop)
}

pub fn remove_entry_at(path: &Path, f: &mut Factors, index: usize) -> Result<()> {
    let _directory = super::writer_lock(path)?;
    let mut store = Store::at(path, f, true)?;
    store.remove(index)?;
    store.commit(f).map(drop)
}

pub fn sample_title_at(
    path: &Path,
    f: &mut Factors,
    edit: Option<&str>,
) -> Result<Zeroizing<String>> {
    let _directory = edit.map(|_| super::writer_lock(path)).transpose()?;
    let mut store = Store::at(path, f, edit.is_some())?;
    let current = store.read(
        0,
        "Title",
        &[
            ("UserName", "Protected User Name"),
            ("Password", "ProtectedPassword"),
        ],
    )?;
    ensure!(
        current.len() <= 512 && !current.chars().any(char::is_control),
        "invalid title"
    );
    if let Some(title) = edit {
        ensure!(
            !title.trim().is_empty() && title.len() <= 512 && !title.chars().any(char::is_control),
            "invalid title"
        );
        store.edit(Edit {
            index: 0,
            field: "Title",
            value: title,
        })?;
        store.commit(f)?;
        return Ok(Zeroizing::new(title.to_owned()));
    }
    Ok(current)
}

pub(super) fn change_copy(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    change: Change,
) -> Result<Info> {
    validate(data, data.len() as u64)?;
    let mut tmp = temporary(path)?;
    tmp.write_all(data)?;
    let mut store = Store::at(tmp.path(), f, true)?;
    match change {
        Change::Edit(edit) => store.edit(edit)?,
        Change::Remove(index) => store.remove(index)?,
    }
    let db = store.commit(f)?.vault()?;
    let info = db.scoped(Scope::default(), |_, _| Ok(()))?;
    drop(db);
    tmp.as_file().sync_all()?;
    super::publish(tmp, path, data, true)?;
    Ok(info)
}

pub fn add_entry_at(path: &Path, f: &mut Factors, fields: &[(&str, &str)]) -> Result<usize> {
    let _directory = super::writer_lock(path)?;
    let mut store = Store::at(path, f, true)?;
    let index = store.append(fields)?;
    store.commit(f)?;
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_and_random_access() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("Personal");
        let mut f = Factors {
            password: Some("public test"),
            ..Default::default()
        };
        create_rqdbx(&mut f, &path, Memory::MiB64)?;
        let data = std::fs::read(&path)?;
        assert!(is_indexed(&data));
        assert!(data.windows(MAGIC.len()).any(|window| window == MAGIC));
        assert!(
            !data
                .windows(b"KeeRust RQDBX 1.0".len())
                .any(|w| w == b"KeeRust RQDBX 1.0")
        );
        let mut old = data;
        let offset = old.windows(MAGIC.len()).position(|w| w == MAGIC).unwrap();
        old[offset + 7] = b'H';
        assert!(
            inspect(&old, &mut f)
                .unwrap_err()
                .to_string()
                .contains("Unsupported RQDBX layout")
        );
        for (i, user) in ["one", "two"].iter().enumerate() {
            assert_eq!(
                add_entry_at(&path, &mut f, &[("Title", user), ("Password", "same")])?,
                i
            );
        }
        let before = Store::at(&path, &mut f, false)?;
        let a = before.entry(0)?;
        let b = before.entry(1)?;
        let old = before.records[a];
        let first = fetch(&before.db, a + 1, ENTRY)?;
        let second = fetch(&before.db, b + 1, ENTRY)?;
        assert_ne!(old.revision, before.records[b].revision);
        assert!(
            old.open(&before.root, &(b as u64).to_le_bytes(), second.clone())
                .is_err()
        );
        drop(before);
        edit_field_at(
            &path,
            &mut f,
            Edit {
                index: 0,
                field: "Password",
                value: "same",
            },
        )?;
        let after = Store::at(&path, &mut f, false)?;
        assert_ne!(old.revision, after.records[a].revision);
        let fresh = fetch(&after.db, a + 1, ENTRY)?;
        assert_ne!(fresh, first);
        assert!(
            old.open(&after.root, &(a as u64).to_le_bytes(), fresh)
                .is_err()
        );
        assert_eq!(second, fetch(&after.db, b + 1, ENTRY)?);
        drop(after);
        assert_eq!(inspect(&std::fs::read(&path)?, &mut f)?.entries, 2);
        let conn = Connection::open(&path)?;
        conn.execute(
            "UPDATE records SET body=? WHERE id=?",
            params![first, a + 1],
        )?;
        let error = read_field_at(&path, &mut f, 0, "Title").unwrap_err();
        assert!(error.to_string().contains("database header was verified"));
        assert_eq!(*read_field_at(&path, &mut f, 1, "Title")?, "two");
        assert!(inspect(&std::fs::read(&path)?, &mut f).is_err());
        Ok(())
    }
}
