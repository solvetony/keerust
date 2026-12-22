use super::*;

pub(super) enum Change<'a> {
    Edit(Edit<'a>),
    Remove(usize),
}

#[derive(Default)]
pub(super) struct Scope<'a> {
    pub index: Option<usize>,
    pub group: Option<&'a str>,
    pub fields: &'a [&'a str],
    pub expected: &'a [(&'a str, &'a str)],
    pub remove: Option<usize>,
}

impl Scope<'_> {
    pub fn selected(&self, index: usize) -> bool {
        self.index.is_none_or(|i| i == index)
    }
}

impl FieldCipher {
    pub(super) fn skip(&mut self, n: usize) -> Result<()> {
        match self {
            Self::Modern { cpu, .. } => cpu.try_seek(cpu.current_pos::<u64>() + n as u64),
            Self::Legacy(cpu) => cpu.try_seek(cpu.current_pos::<u64>() + n as u64),
        }
        .map_err(|_| anyhow::anyhow!("invalid field offset"))
    }

    pub(super) fn rewrap(&mut self, new: &mut Self, data: &mut [u8]) -> Result<()> {
        // Combine both masks first so the field never passes through plaintext.
        let mut mask = Zeroizing::new([0u8; 4096]);
        for block in data.chunks_mut(mask.len()) {
            let pad = &mut mask[..block.len()];
            self.apply(pad)?;
            new.apply(pad)?;
            for (byte, k) in block.iter_mut().zip(pad.iter()) {
                *byte ^= *k;
            }
            pad.zeroize();
        }
        Ok(())
    }
}

impl Vault<'_> {
    pub(super) fn scoped(
        &self,
        scope: Scope,
        mut handler: impl FnMut(usize, &Entry) -> Result<()>,
    ) -> Result<Info> {
        let mut index = 0;
        let wanted = scope.index;
        let info = self.scan_mode(
            Mode::Fields(scope),
            |entry| {
                if wanted.is_none_or(|i| i == index) {
                    handler(index, entry)?;
                }
                index += 1;
                Ok(())
            },
            std::io::sink(),
            None,
        )?;
        ensure!(wanted.is_none_or(|i| i < info.entries), "entry missing");
        Ok(info)
    }
}

pub fn visit_titles(
    data: &[u8],
    f: &mut Factors,
    mut visit: impl FnMut(usize, &str, &str) -> Result<()>,
) -> Result<Info> {
    let db = Vault::open(data, f)?;
    let titles = || Scope {
        fields: &["Title"],
        ..Default::default()
    };
    db.scoped(titles(), |_, _| Ok(()))?;
    db.scoped(titles(), |index, entry| {
        visit(index, &entry.group, entry.field("Title"))
    })
}

pub fn read_field(
    data: &[u8],
    f: &mut Factors,
    index: usize,
    name: &str,
) -> Result<Zeroizing<String>> {
    read_checked_field(data, f, index, name, &[])
}

pub fn visit_group_field(
    data: &[u8],
    f: &mut Factors,
    group: &str,
    field: &str,
    mut visit: impl FnMut(usize, &str) -> Result<()>,
) -> Result<()> {
    Vault::open(data, f)?.scoped(
        Scope {
            group: Some(group),
            fields: &[field],
            ..Default::default()
        },
        |index, entry| {
            if let [(name, value)] = entry.fields.as_slice()
                && name == field
            {
                visit(index, value)?;
            }
            Ok(())
        },
    )?;
    Ok(())
}

pub fn read_sample_title(data: &[u8], f: &mut Factors) -> Result<Zeroizing<String>> {
    read_checked_field(
        data,
        f,
        0,
        "Title",
        &[
            ("UserName", "Protected User Name"),
            ("Password", "ProtectedPassword"),
        ],
    )
}

fn read_checked_field(
    data: &[u8],
    f: &mut Factors,
    index: usize,
    name: &str,
    expected: &[(&str, &str)],
) -> Result<Zeroizing<String>> {
    let db = Vault::open(data, f)?;
    if let Some(store) = &db.indexed {
        return store.read(index, name, expected);
    }
    let mut result = None;
    let info = db.scoped(
        Scope {
            index: Some(index),
            fields: &[name],
            expected,
            ..Default::default()
        },
        |_, e| {
            ensure!(e.fields.len() == 1, "missing or duplicate field");
            result = Some(e.fields[0].1.clone());
            Ok(())
        },
    )?;
    if !expected.is_empty() {
        ensure!(info.entries == 1, "expected one sample entry");
    }
    result.ok_or_else(|| anyhow::anyhow!("field missing"))
}

pub fn search_entries(data: &[u8], f: &mut Factors, term: &str) -> Result<Vec<usize>> {
    search_catalog_impl(data, f, term, false)
}

pub fn search_catalog(data: &[u8], f: &mut Factors, term: &str) -> Result<Vec<usize>> {
    search_catalog_impl(data, f, term, true)
}

fn search_catalog_impl(
    data: &[u8],
    f: &mut Factors,
    term: &str,
    include_group: bool,
) -> Result<Vec<usize>> {
    let mut hits = Vec::new();
    Vault::open(data, f)?.scoped(
        Scope {
            fields: &["Title", "UserName", "URL", "Notes"],
            ..Default::default()
        },
        |i, e| {
            let matched = if include_group {
                let group = Zeroizing::new(e.group.to_lowercase());
                !e.search_disabled
                    && term.split_whitespace().all(|word| {
                        group.contains(Zeroizing::new(word.to_lowercase()).as_str())
                            || e.matches(word)
                    })
            } else {
                e.matches(term)
            };
            if matched {
                hits.push(i);
            }
            Ok(())
        },
    )?;
    Ok(hits)
}

pub fn remove_entry(data: &[u8], f: &mut Factors, path: &Path, index: usize) -> Result<Info> {
    if indexed::is_indexed(data) {
        return indexed::change_copy(data, f, path, Change::Remove(index));
    }
    let db = Vault::open(data, f)?;
    ensure!(db.modern.is_some(), "RQDBX required");
    indexed::create(
        Some(&db),
        f,
        path,
        Some(Change::Remove(index)),
        path.try_exists()?.then_some(data),
        &mut |_| Ok(()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_edit_keeps_unrelated_fields_opaque() -> Result<()> {
        let mut encoder = rqdbx::cipher(&[1; 64]);
        let mut field = |name: &str, mut data: Vec<u8>| {
            encoder.apply(&mut data).unwrap();
            format!(
                r#"<String><Key>{name}</Key><Value Protected="True">{}</Value></String>"#,
                B64.encode(data)
            )
        };
        let id = "<UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>";
        let xml = format!(
            "<KeePassFile><Root><Group>{id}<Entry>{id}{}</Entry><Entry>{id}{}<History><Entry>{id}{}</Entry></History>{}</Entry></Group></Root></KeePassFile>",
            field("Password", vec![255; 4097]),
            field("Title", b"before".to_vec()),
            field("Title", vec![254]),
            field("Password", vec![255])
        );
        let inner = |n| Inner {
            cipher: rqdbx::cipher(&[n; 64]),
            blobs: Default::default(),
            modern: true,
        };
        let mut out = Vec::new();
        scan_xml(
            xml.as_bytes(),
            None,
            inner(1),
            Mode::Fields(Scope::default()),
            |e| {
                assert!(e.fields.is_empty());
                Ok(())
            },
            &mut out,
            Some(Output {
                header: None,
                legacy_source: None,
                stream: rqdbx::cipher(&[2; 64]),
                edit: Some(Edit {
                    index: 1,
                    field: "Title",
                    value: "after",
                }),
            }),
        )?;
        let mut matches = 0;
        scan_xml(
            out.as_slice(),
            None,
            inner(2),
            Mode::Fields(Scope {
                index: Some(1),
                fields: &["Title"],
                ..Default::default()
            }),
            |e| {
                if !e.fields.is_empty() {
                    assert_eq!(e.fields.len(), 1);
                    assert_eq!(e.field("Title"), "after");
                    matches += 1;
                }
                Ok(())
            },
            std::io::sink(),
            None,
        )?;
        assert_eq!(matches, 1);
        Ok(())
    }
}
