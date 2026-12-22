use super::*;
use anyhow::Context;

#[derive(Default)]
pub struct Details {
    pub attributes: Vec<String>,
    pub attachments: Vec<String>,
    pub versions: usize,
    pub version_times: Vec<String>,
    pub(super) current: Vec<(String, Zeroizing<String>)>,
    pub icon: usize,
    pub(super) index: usize,
    pub(super) version: Option<usize>,
    pub(super) preview: bool,
    pub(super) fields: Vec<(String, Zeroizing<String>)>,
    pub(super) attachment: Option<usize>,
    pub(super) reference: Option<Vec<u8>>,
    pub(super) bytes: Option<Zeroizing<Vec<u8>>>,
}

impl Details {
    fn scan(&mut self, db: &Vault, index: usize) -> Result<()> {
        let count = if let Some(store) = &db.indexed {
            self.index = 0;
            let mut reader = store.reader(Some(index))?;
            let inner = rqdbx::inner(&mut reader, |_, _| Ok(()))?;
            scan_xml(
                reader,
                None,
                inner,
                Mode::Details(self),
                |_| Ok(()),
                std::io::sink(),
                None,
            )?
        } else {
            self.index = index;
            db.scan_mode(Mode::Details(self), |_| Ok(()), std::io::sink(), None)?
        };
        ensure!(self.index < count.entries, "Missing entry");
        Ok(())
    }
}

pub fn details(data: &[u8], f: &mut Factors, index: usize) -> Result<Details> {
    let mut d = Details::default();
    d.scan(&Vault::open(data, f)?, index)?;
    Ok(d)
}

pub fn history_preview(
    data: &[u8],
    f: &mut Factors,
    index: usize,
    version: usize,
) -> Result<Zeroizing<String>> {
    use std::fmt::Write;
    let mut d = Details {
        version: Some(version),
        preview: true,
        ..Default::default()
    };
    d.scan(&Vault::open(data, f)?, index)?;
    ensure!(version < d.versions, "Missing history version");
    let mut text = Zeroizing::new(String::new());
    for (key, value) in d.fields {
        let status = match d.current.iter().find(|(name, _)| name == &key) {
            Some((_, current)) if current == &value => "Unchanged",
            Some(_) => "Changed",
            None => "Missing from current entry",
        };
        writeln!(text, "{status} · {key}\n{}\n", value.as_str())?;
    }
    Ok(text)
}

pub fn attachment(
    data: &[u8],
    f: &mut Factors,
    index: usize,
    number: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let db = Vault::open(data, f)?;
    let mut d = Details {
        attachment: Some(number),
        ..Default::default()
    };
    d.scan(&db, index)?;
    if let Some(id) = d.reference.take() {
        if db.modern.is_some() {
            rqdbx::inner(&mut db.reader()?, |i, bytes| {
                if i.to_string().as_bytes() == id {
                    d.bytes = Some(Zeroizing::new(bytes.to_vec()))
                }
                Ok(())
            })?;
        } else {
            db.scan_mode(
                Mode::Blob(&id, &mut d.bytes),
                |_| Ok(()),
                std::io::sink(),
                None,
            )?;
        }
    }
    d.bytes.context("Attachment unavailable")
}

pub fn restore_fields(path: &Path, f: &mut Factors, index: usize, version: usize) -> Result<()> {
    let source = super::read_database(path)?;
    let db = Vault::open(&source, f)?;
    let mut d = Details {
        version: Some(version),
        ..Default::default()
    };
    d.scan(&db, index)?;
    let fields: Vec<_> = d
        .fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    ensure!(!fields.is_empty(), "No fields in this version");
    manage::apply(path, f, index, Mutation::Edit(&fields), &source, &db)
}
