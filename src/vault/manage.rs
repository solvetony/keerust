use super::*;
use quick_xml::escape::escape;

pub enum Mutation<'a> {
    Attach(&'a str, &'a [u8]),
    Detach(usize),
    DropAttribute(usize),
    DropVersion(usize),
    Snapshot,
    Icon(usize),
    GroupAdd(&'a str),
    GroupRename(&'a str),
    GroupRemove,
    Add(&'a [(&'a str, &'a str)]),
    AddInNewGroup(&'a str, &'a [(&'a str, &'a str)]),
    Edit(&'a [(&'a str, &'a str)]),
    Remove,
    Clone(&'a str),
    Rename(&'a str),
}

pub(super) struct Plan<'a> {
    pub index: usize,
    pub change: Mutation<'a>,
    pub done: bool,
    pub seen: Vec<String>,
}

fn uuid() -> String {
    B64.encode(rand::random::<[u8; 16]>())
}

pub(super) fn field(
    out: &mut dyn Write,
    stream: &mut FieldCipher,
    name: &str,
    value: &str,
) -> Result<()> {
    let mut bytes = Zeroizing::new(value.as_bytes().to_vec());
    stream.apply(&mut bytes)?;
    write!(
        out,
        r#"<String><Key>{}</Key><Value Protected="True">{}</Value></String>"#,
        escape(name),
        B64.encode(&bytes)
    )?;
    Ok(())
}

pub(super) fn insert(
    out: &mut dyn Write,
    stream: &mut FieldCipher,
    fields: &[(&str, &str)],
    icon: usize,
    attachment: Option<&(String, Zeroizing<Vec<u8>>)>,
) -> Result<()> {
    write!(out, "<Entry><UUID>{}</UUID><IconID>{icon}</IconID>", uuid())?;
    for &(name, value) in fields {
        field(out, stream, name, value)?;
    }
    if let Some((name, bytes)) = attachment {
        let encoded = Zeroizing::new(B64.encode(bytes));
        write!(
            out,
            "<Binary><Key>{}</Key><Value>{}</Value></Binary>",
            escape(name),
            encoded.as_str()
        )?;
    }
    out.write_all(b"</Entry>")?;
    Ok(())
}

impl Plan<'_> {
    pub fn group_end(
        &mut self,
        id: usize,
        out: &mut dyn Write,
        stream: &mut FieldCipher,
    ) -> Result<()> {
        if id == self.index {
            match self.change {
                Mutation::GroupAdd(name) => write!(
                    out,
                    "<Group><UUID>{}</UUID><Name>{}</Name><IconID>48</IconID></Group>",
                    uuid(),
                    escape(name)
                )?,
                Mutation::Add(fields) => insert(out, stream, fields, 0, None)?,
                Mutation::AddInNewGroup(name, fields) => {
                    write!(
                        out,
                        "<Group><UUID>{}</UUID><Name>{}</Name><IconID>48</IconID>",
                        uuid(),
                        escape(name)
                    )?;
                    insert(out, stream, fields, 0, None)?;
                    out.write_all(b"</Group>")?;
                }
                _ => return Ok(()),
            }
            self.done = true;
        }
        Ok(())
    }
    pub fn entry_end(
        &mut self,
        id: usize,
        entry: &Entry,
        out: &mut dyn Write,
        stream: &mut FieldCipher,
    ) -> Result<()> {
        if id == self.index {
            if let Mutation::Edit(changes) = self.change {
                for &(name, value) in changes {
                    if !self.seen.iter().any(|s| s == name) {
                        field(out, stream, name, value)?;
                    }
                }
                self.done = true;
            }
            if let Mutation::Clone(title) = self.change {
                out.write_all(b"</Entry>")?;
                let mut fields = vec![("Title", title)];
                for (name, value) in &entry.fields {
                    if name != "Title" {
                        fields.push((name.as_str(), value.as_str()));
                    }
                }
                write!(
                    out,
                    "<Entry><UUID>{}</UUID><IconID>{}</IconID>",
                    uuid(),
                    entry.icon_id
                )?;
                for (k, v) in fields {
                    field(out, stream, k, v)?;
                }
                self.done = true;
            }
        }
        Ok(())
    }
}

fn intermediate(
    path: &Path,
    source: Option<&Vault>,
    extra: Option<&[u8]>,
    build: impl FnOnce(&mut dyn Write, FieldCipher) -> Result<()>,
) -> Result<Vault<'static>> {
    let modern = source.and_then(|d| d.modern);
    let start: Key = rand::random();
    let iv = rand::random();
    let key = Locked::random()?;
    let stream = Locked::random()?;
    let mut ciphertext = ciphertext_spool(path);
    // Only the final KDBX writer needs compression. Keep staging out of gzip scratch.
    let mut enc = Encoder::new(
        BufWriter::with_capacity(64 * 1024, &mut ciphertext),
        &key,
        iv,
        modern.is_none().then_some(&start),
    )?;
    let cipher = if let Some(db) = source.filter(|_| modern.is_some()) {
        let seed = Locked::<64>::random()?;
        rqdbx::field(&mut enc, 1, &3u32.to_le_bytes())?;
        rqdbx::field(&mut enc, 2, &*seed)?;
        rqdbx::inner(&mut db.reader()?, |_, data| {
            rqdbx::attachment(&mut enc, data)
        })?;
        if let Some(bytes) = extra {
            rqdbx::attachment(&mut enc, bytes)?;
        }
        rqdbx::field(&mut enc, 0, &[])?;
        rqdbx::cipher(&*seed)
    } else {
        FieldCipher::Legacy(Box::new(salsa(&stream)))
    };
    build(&mut enc, cipher)?;
    enc.finish()?;
    Ok(Vault {
        indexed: None,
        body: Body::from_spool(ciphertext)?,
        key,
        iv: Zeroizing::new(iv.to_vec()),
        outer: OuterCipher::Aes,
        gzip: false,
        modern,
        rounds: source.map_or(1_000_000, |db| db.rounds),
        keepassx_xml: source.is_some_and(|db| db.keepassx_xml),
        stream,
        header: [0; 32],
        start,
    })
}

#[test]
fn management_and_import_stage_without_gzip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("staged");
    let source = Vault::open(
        include_bytes!("../../tests/data/Login.rqdbx"),
        &mut Factors {
            password: Some("masterpw"),
            rqkey: Some("tests/data/Login.rqkey".into()),
            ..Default::default()
        },
    )?;
    for db in [None, Some(&source)] {
        let staged = intermediate(&path, db, db.map(|_| b"file".as_slice()), |out, _| {
            out.write_all(b"<KeePassFile/>")?;
            Ok(())
        })?;
        assert!(!staged.gzip);
        let mut reader = staged.reader()?;
        if db.is_some() {
            let inner = rqdbx::inner(&mut reader, |_, bytes| {
                assert_eq!(bytes, b"file");
                Ok(())
            })?;
            assert_eq!(inner.blobs.len(), 1);
        }
        let mut payload = Zeroizing::new(Vec::new());
        reader.read_to_end(&mut payload)?;
        assert_eq!(*payload, b"<KeePassFile/>");
    }
    Ok(())
}

fn persist(source: &[u8], db: Vault, f: &mut Factors, path: &Path) -> Result<()> {
    let (_, tmp) = match db.modern {
        Some(cost) if is_indexed(source) => rqdbx::stage(Some(&db), f, path, cost, None)?,
        Some(cost) => rqdbx::stage_kdbx4(
            Some(&db),
            f,
            path,
            cost,
            u32::from_le_bytes(source[8..12].try_into()?),
        )?,
        None => stage(db, f, path, false, None)?,
    };
    super::publish(tmp, path, source, false)?;
    Ok(())
}

pub fn modify(path: &Path, f: &mut Factors, index: usize, change: Mutation<'_>) -> Result<()> {
    let source = super::read_database(path)?;
    modify_snapshot(path, f, index, change, &source)
}

pub fn modify_snapshot(
    path: &Path,
    f: &mut Factors,
    index: usize,
    change: Mutation<'_>,
    source: &[u8],
) -> Result<()> {
    let db = Vault::open(source, f)?;
    apply(path, f, index, change, source, &db)
}
pub(super) fn apply(
    path: &Path,
    f: &mut Factors,
    index: usize,
    change: Mutation<'_>,
    source: &[u8],
    db: &Vault,
) -> Result<()> {
    db.scan(false, |_| Ok(()), std::io::sink(), None)?;
    match &change {
        Mutation::Icon(id) => ensure!(*id < 69, "Invalid icon"),
        Mutation::Attach(name, bytes) => ensure!(
            !name.is_empty() && bytes.len() <= 750 * 1024,
            "Attachment limit is 750 KiB"
        ),
        Mutation::Edit(fields) => {
            let mut names = std::collections::HashSet::new();
            for (name, _) in *fields {
                ensure!(
                    !name.trim().is_empty() && names.insert(*name),
                    "Invalid field name"
                );
            }
        }
        Mutation::GroupRemove => ensure!(index != 0, "Cannot delete root"),
        Mutation::GroupAdd(name)
        | Mutation::GroupRename(name)
        | Mutation::AddInNewGroup(name, _)
        | Mutation::Clone(name) => {
            ensure!(!name.trim().is_empty(), "Enter a name")
        }
        _ => {}
    }
    let mut plan = Plan {
        index,
        change,
        done: false,
        seen: Vec::new(),
    };
    let updated = intermediate(
        path,
        Some(db),
        if let Mutation::Attach(_, b) = plan.change {
            Some(b)
        } else {
            None
        },
        |out, stream| {
            db.scan_mode(
                Mode::Manage(&mut plan),
                |_| Ok(()),
                out,
                Some(Output {
                    header: db.modern.is_none().then_some([0; 32]),
                    stream,
                    edit: None,
                    legacy_source: None,
                }),
            )?;
            Ok(())
        },
    )?;
    persist(source, updated, f, path)
}

pub fn change_key(path: &Path, old: &mut Factors, new: &mut Factors) -> Result<()> {
    let source = super::read_database(path)?;
    let db = Vault::open(&source, old)?;
    if is_indexed(&source) {
        new.rqkey.clone_from(&old.rqkey);
    }
    persist(&source, db, new, path)
}

pub fn repair_copy(source: &[u8], f: &mut Factors, dest: &Path) -> Result<()> {
    let db = Vault::open(source, f)?;
    ensure!(db.modern.is_none(), "Legacy repair only");
    let (_, tmp) = stage(db, f, dest, true, None)?;
    tmp.persist_noclobber(dest)?;
    Ok(())
}

pub fn import_file(source: &[u8], old: &Factors, new: &mut Factors, dest: &Path) -> Result<()> {
    ensure!(old.token.is_none(), "KeePass 1 has no challenge response");
    let password = old.password.unwrap_or_default();

    let db = intermediate(dest, None, None, |out, mut stream| {
        write!(
            out,
            "<KeePassFile><Meta><DatabaseName>Imported</DatabaseName></Meta><Root><Group><UUID>{}</UUID><Name>Root</Name>",
            uuid()
        )?;
        let mut current = None;
        let mut seen = std::collections::HashSet::new();
        let groups = import_kdb(source, password, old.file, |entry| {
            if current.as_ref() != Some(&entry.group) {
                if current.is_some() {
                    out.write_all(b"</Group>")?;
                }
                write!(
                    out,
                    "<Group><UUID>{}</UUID><Name>{}</Name>",
                    uuid(),
                    escape(&entry.group)
                )?;
                current = Some(entry.group.clone());
                seen.insert(entry.group.clone());
            }
            let fields = entry
                .fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>();
            insert(
                out,
                &mut stream,
                &fields,
                entry.icon_id,
                entry.legacy_attachment.as_ref(),
            )?;
            Ok(())
        })?;
        if current.is_some() {
            out.write_all(b"</Group>")?;
        }
        for group in groups {
            if !seen.contains(&group) {
                write!(
                    out,
                    "<Group><UUID>{}</UUID><Name>{}</Name></Group>",
                    uuid(),
                    escape(&group)
                )?;
            }
        }
        out.write_all(b"</Group></Root></KeePassFile>")?;
        Ok(())
    })?;
    indexed::create(Some(&db), new, dest, None, None, &mut |_| Ok(()))?;
    Ok(())
}
