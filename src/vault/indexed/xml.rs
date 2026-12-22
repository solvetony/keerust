use super::*;

fn remask(xml: &mut [u8], from: &mut FieldCipher, to: &mut FieldCipher) -> Result<()> {
    let mut r = Reader::from_reader(&*xml);
    let mut spans = Vec::new();
    loop {
        match r.read_event()? {
            Event::Start(e)
                if e.try_get_attribute("Protected")?
                    .is_some_and(|a| a.value.as_ref() == b"True") =>
            {
                let start = r.buffer_position() as usize;
                match r.read_event()? {
                    Event::Text(_) => spans.push(start..r.buffer_position() as usize),
                    Event::End(_) => {}
                    _ => bail!("invalid protected value"),
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    for span in spans {
        let mut bytes = Zeroizing::new(B64.decode(&xml[span.clone()])?);
        from.rewrap(to, &mut bytes)?;
        B64.encode_slice(bytes, &mut xml[span])?;
    }
    Ok(())
}

impl Store {
    pub(super) fn split(&mut self, src: &Vault) -> Result<()> {
        let mut reader = src.reader()?;
        let mut from = rqdbx::inner(&mut reader, |_, bytes| self.push(BLOB, bytes))?.cipher;
        self.push(END, &[])?;
        let mut reader = Reader::from_reader(PlainReader::new(reader)?);
        let mut buf = Zeroizing::new(Vec::new());
        let mut part = Zeroizing::new(Vec::new());
        let mut depth = 0usize;
        loop {
            buf.zeroize();
            let event = reader.read_event_into(&mut buf)?;
            if matches!(event, Event::Eof) {
                break;
            }
            if let Event::Start(e) = &event
                && e.name().as_ref() == b"Entry"
            {
                if depth == 0 {
                    if !part.is_empty() {
                        self.push(META, &part)?;
                        part.zeroize();
                    }
                    part.resize(64, 0);
                }
                depth += 1;
            }
            Writer::new(&mut *part).write_event(event.borrow())?;
            if let Event::End(e) = &event
                && e.name().as_ref() == b"Entry"
            {
                depth = depth.checked_sub(1).context("entry nesting")?;
                if depth == 0 {
                    let (seed, xml) = part.split_at_mut(64);
                    rand::fill(&mut *seed);
                    remask(xml, &mut from, &mut rqdbx::cipher(seed))?;
                    self.push(ENTRY, &part)?;
                    part.zeroize();
                }
            }
        }
        ensure!(depth == 0, "incomplete entry");
        self.push(META, &part)
    }

    pub(in crate::vault) fn reader(&self, selected: Option<usize>) -> Result<Box<dyn Read + '_>> {
        let seed = Locked::<64>::random()?;
        let mut header = Zeroizing::new(Vec::new());
        rqdbx::field(&mut *header, 1, &3u32.to_le_bytes())?;
        rqdbx::field(&mut *header, 2, &*seed)?;
        Ok(Box::new(Stream {
            store: self,
            next: 0,
            only: selected.map(|index| self.entry(index)).transpose()?,
            buffer: Cursor::new(header),
            stream: rqdbx::cipher(&*seed),
        }))
    }
}

struct Stream<'a> {
    store: &'a Store,
    next: usize,
    only: Option<usize>,
    buffer: Cursor<Zeroizing<Vec<u8>>>,
    stream: FieldCipher,
}

impl Stream<'_> {
    fn refill(&mut self) -> Result<bool> {
        while let Some(rec) = self.store.records.get(self.next) {
            let i = self.next;
            self.next += 1;
            if rec.kind == DELETED || (rec.kind == ENTRY && self.only.is_some_and(|n| n != i)) {
                continue;
            }
            let mut bytes = if self.only.is_some() && rec.kind == BLOB {
                Zeroizing::new(Vec::new())
            } else {
                self.store.load(i)?
            };
            let mut start = 0;
            match rec.kind {
                BLOB | END => {
                    let mut framed = Zeroizing::new(Vec::new());
                    if rec.kind == BLOB {
                        rqdbx::attachment(&mut *framed, &bytes)?
                    } else {
                        rqdbx::field(&mut *framed, 0, &[])?;
                    }
                    bytes = framed;
                }
                ENTRY => {
                    ensure!(bytes.len() >= 64, "invalid entry");
                    let (seed, xml) = bytes.split_at_mut(64);
                    remask(xml, &mut rqdbx::cipher(seed), &mut self.stream)?;
                    seed.zeroize();
                    start = 64;
                }
                META => {}
                _ => bail!("invalid record"),
            }
            self.buffer = Cursor::new(bytes);
            self.buffer.set_position(start);
            return Ok(true);
        }
        Ok(false)
    }
}
impl Read for Stream<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let start = self.buffer.position() as usize;
            let n = self.buffer.read(out)?;
            self.buffer.get_mut()[start..start + n].zeroize();
            if n != 0 || out.is_empty() || !self.refill().map_err(std::io::Error::other)? {
                return Ok(n);
            }
        }
    }
}

const START: &[u8] = b"<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>";
const STOP: &[u8] = b"</Group></Root></KeePassFile>";

impl Store {
    fn one(
        &self,
        i: usize,
        mode: Mode,
        visit: impl FnMut(&Entry) -> Result<()>,
        sink: impl Write,
        output: Option<Output>,
    ) -> Result<()> {
        let raw = self.load(i)?;
        ensure!(raw.len() >= 64, "short entry");
        let (key, xml) = raw.split_at(64);
        let blobs = self
            .records
            .iter()
            .take_while(|r| r.kind == BLOB)
            .enumerate()
            .map(|(i, _)| (i.to_string().into_bytes(), (i, [0; 32])))
            .collect();
        let inner = Inner {
            cipher: rqdbx::cipher(key),
            modern: true,
            blobs,
        };
        let input = START.chain(xml).chain(STOP);
        let info = scan_xml(input, None, inner, mode, visit, sink, output)?;
        ensure!(info.entries == 1, "invalid record");
        Ok(())
    }

    pub(in crate::vault) fn selected_fields(
        &self,
        index: usize,
        scope: Scope,
        visit: impl FnMut(&Entry) -> Result<()>,
    ) -> Result<()> {
        self.one(
            self.entry(index)?,
            Mode::Fields(scope),
            visit,
            std::io::sink(),
            None,
        )
    }

    pub(in crate::vault) fn read(
        &self,
        index: usize,
        name: &str,
        expected: &[(&str, &str)],
    ) -> Result<Zeroizing<String>> {
        if !expected.is_empty() {
            ensure!(
                self.records.iter().filter(|r| r.kind == ENTRY).count() == 1,
                "expected one sample entry"
            );
        }
        let mut result = None;
        self.selected_fields(
            index,
            Scope {
                index: Some(0),
                fields: &[name],
                expected,
                ..Default::default()
            },
            |e| {
                ensure!(e.fields.len() == 1, "missing or duplicate field");
                result = Some(e.fields[0].1.clone());
                Ok(())
            },
        )?;
        result.context("field missing")
    }

    pub(super) fn edit(&mut self, edit: Edit) -> Result<()> {
        let i = self.entry(edit.index)?;
        let seed = Locked::<64>::random()?;
        let mut out = Zeroizing::new(Vec::new());
        let output = Output {
            header: None,
            legacy_source: None,
            stream: rqdbx::cipher(&*seed),
            edit: Some(Edit { index: 0, ..edit }),
        };
        self.one(
            i,
            Mode::Fields(Scope::default()),
            |_| Ok(()),
            &mut *out,
            Some(output),
        )?;
        let xml = out
            .strip_prefix(START)
            .and_then(|b| b.strip_suffix(STOP))
            .context("invalid entry envelope")?;
        let mut updated = Zeroizing::new(Vec::with_capacity(64 + xml.len()));
        updated.extend_from_slice(&*seed);
        updated.extend_from_slice(xml);
        self.write(i, ENTRY, &updated)?;
        ensure!(
            self.read(edit.index, edit.field, &[])?.as_str() == edit.value,
            "edit verification failed"
        );
        Ok(())
    }

    pub(super) fn remove(&mut self, index: usize) -> Result<()> {
        let i = self.entry(index)?;
        self.load(i)?;
        ensure!(
            self.db.execute("DELETE FROM records WHERE id=?", [i + 1])? == 1,
            "missing entry"
        );
        self.records[i] = Record::new(DELETED);
        Ok(())
    }
}

impl Store {
    pub(super) fn append(&mut self, fields: &[(&str, &str)]) -> Result<usize> {
        ensure!(!fields.is_empty(), "invalid number of fields");
        let mut names = std::collections::HashSet::new();
        let mut entry = Zeroizing::new(vec![0; 64]);
        rand::fill(entry.as_mut_slice());
        let mut stream = rqdbx::cipher(&entry);
        write!(
            &mut *entry,
            "<Entry><UUID>{}</UUID>",
            B64.encode(rand::random::<[u8; 16]>())
        )?;
        for &(name, value) in fields {
            ensure!(
                !name.is_empty()
                    && name.len() <= 1024
                    && !name.chars().any(char::is_control)
                    && names.insert(name),
                "invalid field name"
            );
            ensure!(value.len() <= 768 * 1024, "field limit");
            let mut protected = Zeroizing::new(value.as_bytes().to_vec());
            stream.apply(&mut protected)?;
            write!(
                &mut *entry,
                r#"<String><Key>{}</Key><Value Protected="True">{}</Value></String>"#,
                quick_xml::escape::escape(name),
                B64.encode(protected)
            )?;
            ensure!(entry.len() <= LIMIT, "entry size limit");
        }
        entry.extend_from_slice(b"</Entry>");
        let last = self.records.len() - 1;
        ensure!(self.records[last].kind == META, "missing root group");
        let tail = self.load(last)?;
        let mut reader = Reader::from_reader(tail.as_slice());
        reader.config_mut().allow_unmatched_ends = true;
        let mut end = None;
        loop {
            let pos = reader.buffer_position() as usize;
            match reader.read_event()? {
                Event::End(e) if e.name().as_ref() == b"Group" => end = Some(pos),
                Event::Eof => break,
                _ => {}
            }
        }
        let at = end.context("missing root group end")?;
        let index = self.records.iter().filter(|r| r.kind == ENTRY).count();
        self.write(last, META, &tail[..at])?;
        self.push(ENTRY, &entry)?;
        self.push(META, &tail[at..])?;
        self.one(
            self.entry(index)?,
            Mode::Fields(Scope {
                expected: fields,
                ..Default::default()
            }),
            |_| Ok(()),
            std::io::sink(),
            None,
        )?;
        Ok(index)
    }
}
