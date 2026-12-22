use super::*;

fn standard(name: &str) -> bool {
    matches!(name, "Title" | "UserName" | "Password" | "URL" | "Notes")
}

pub(super) fn worker(
    action: &str,
    path: &Path,
    f: &mut Factors,
    index: usize,
    input: &str,
) -> Result<Zeroizing<String>> {
    use vault::Mutation;
    let change = match action {
        "details" => {
            let d = vault::details(&vault::read_database(path)?, f, index)?;
            let mut result = Zeroizing::new(format!("{} {}\n", d.versions, d.icon));
            for (prefix, items) in [
                ("a", d.attributes),
                ("b", d.attachments),
                ("h", d.version_times),
            ] {
                for name in items {
                    result.push_str(prefix);
                    result.push_str(&BASE64_STANDARD.encode(name));
                    result.push('\n');
                }
            }
            return Ok(result);
        }
        "attribute" => {
            let (name, value) = input.split_once('\0').context("Missing attribute")?;
            ensure!(
                !standard(name) && !name.trim().is_empty(),
                "Invalid custom name"
            );
            vault::modify(path, f, index, Mutation::Edit(&[(name, value)]))?;
            return list_titles(&vault::read_database(path)?, f, true);
        }
        "attribute-copy" => {
            return vault::read_field(&vault::read_database(path)?, f, index, input);
        }
        "attribute-delete" => Mutation::DropAttribute(input.parse()?),
        "icon" => Mutation::Icon(input.parse()?),
        "attach" => {
            let source = destination(input)?;
            let file = std::fs::File::open(&source)?;
            ensure!(file.metadata()?.is_file(), "Select a regular file");
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(750 * 1024 + 1).read_to_end(&mut bytes)?;
            let name = source
                .file_name()
                .and_then(|n| n.to_str())
                .context("Invalid filename")?;
            vault::modify(path, f, index, Mutation::Attach(name, &bytes))?;
            return list_titles(&vault::read_database(path)?, f, true);
        }
        "attachment-size" => {
            let bytes = vault::attachment(&vault::read_database(path)?, f, index, input.parse()?)?;
            return Ok(Zeroizing::new(format!("{} bytes", bytes.len())));
        }
        "extract" => {
            let (number, dest) = input.split_once(' ').context("Missing destination")?;
            let dest = destination(dest)?;
            let bytes = vault::attachment(&vault::read_database(path)?, f, index, number.parse()?)?;
            let mut temp =
                tempfile::NamedTempFile::new_in(dest.parent().context("Invalid destination")?)?;
            temp.write_all(&bytes)?;
            temp.as_file().sync_all()?;
            temp.persist_noclobber(dest)?;
            return Ok(Zeroizing::default());
        }
        "detach" => Mutation::Detach(input.parse()?),
        "snapshot" => Mutation::Snapshot,
        "forget-version" => Mutation::DropVersion(input.parse()?),
        "preview" => {
            return vault::history_preview(&vault::read_database(path)?, f, index, input.parse()?);
        }
        "restore" => {
            vault::restore_fields(path, f, index, input.parse()?)?;
            return list_titles(&vault::read_database(path)?, f, true);
        }
        _ => bail!("Unsupported entry action"),
    };
    vault::modify(path, f, index, change)?;
    list_titles(&vault::read_database(path)?, f, true)
}

pub(super) fn run(db: &mut Database, index: usize, settings: &Settings, page: i32) -> Result<()> {
    let path = &db.path;
    ensure!(db.current(), "Database changed. Reopen first.");
    let raw = db.invoke("details", index, "")?;
    let mut lines = super::decode_payload(&raw)?.lines();
    let (versions, icon) = lines
        .next()
        .and_then(|s| s.split_once(' '))
        .context("Invalid entry summary")?;
    let mut attrs = Vec::new();
    let mut files = Vec::new();
    let mut history = Vec::new();
    let mut count = 0;
    for line in lines {
        let name = String::from_utf8(BASE64_STANDARD.decode(&line[1..])?)?;
        if line.starts_with('a') {
            if !standard(&name) {
                attrs.push((count, name));
            }
            count += 1;
        } else if line.starts_with('h') {
            let version = history.len() + 1;
            history.push(if name.is_empty() {
                format!("Version {version}")
            } else {
                format!("Version {version} · {name}")
            });
        } else {
            files.push(name);
        }
    }
    ensure!(
        history.len() == versions.parse::<usize>()?,
        "Invalid history count"
    );
    let names = attrs.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>();
    let Some((op, n)) = gtk::advanced(&names, &files, &history, icon.parse()?, page, |op, n| {
        ensure!(db.current(), "Database changed. Reopen first.");
        let (title, bytes) = if op == "attachment-size" {
            (
                files[n].clone(),
                db.invoke("attachment-size", index, &n.to_string())?,
            )
        } else if op == "preview" {
            (
                format!("History version {} · Password omitted", n + 1),
                db.invoke("preview", index, &n.to_string())?,
            )
        } else {
            (
                "Custom field".to_owned(),
                db.invoke("attribute-copy", index, &attrs[n].1)?,
            )
        };
        gtk::view_text(&title, decode_payload(&bytes)?, settings)
    })?
    else {
        return Ok(());
    };
    let mut payload = Zeroizing::new(String::new());
    match op {
        "new-attribute" | "attribute" => {
            let name = if op == "new-attribute" {
                let Some(name) = gtk::prompt("Custom attribute name", "")? else {
                    return Ok(());
                };
                ensure!(
                    !standard(&name) && !attrs.iter().any(|(_, a)| a == name.as_str()),
                    "Name already in use"
                );
                name
            } else {
                Zeroizing::new(attrs[n].1.clone())
            };
            let Some(value) = gtk::secret("New attribute value")? else {
                return Ok(());
            };
            payload.push_str(&name);
            payload.push('\0');
            payload.push_str(&value);
        }
        "attribute-copy" => payload.push_str(&attrs[n].1),
        "attach" => {
            let Some(source) = gtk::file(false, c"Attach a file up to 750 KiB", c"")? else {
                return Ok(());
            };
            payload.push_str(&BASE64_STANDARD.encode(source.as_os_str().as_bytes()));
        }
        "extract" => {
            if !gtk::confirm(
                "This writes an unencrypted file outside the database.",
                "Save attachment",
            )? {
                return Ok(());
            }
            let Some(dest) = gtk::file(true, c"Save attachment", c"Attachment")? else {
                return Ok(());
            };
            payload.push_str(&format!(
                "{n} {}",
                BASE64_STANDARD.encode(dest.as_os_str().as_bytes())
            ));
        }
        "snapshot" => {}
        "restore" => {
            let preview = db.invoke("preview", index, &n.to_string())?;
            gtk::view_text(
                "Restore preview · Password omitted",
                decode_payload(&preview)?,
                settings,
            )?;
            if !gtk::confirm(
                "Restore matching fields and add missing fields? Newer extra fields, attachments and the icon are preserved.",
                "Restore version",
            )? {
                return Ok(());
            }
            payload.push_str(&n.to_string());
        }
        _ => {
            let confirm = match op {
                "attribute-delete" => Some("Delete this custom attribute?"),
                "detach" => Some(
                    "Remove the attachment link? Shared binary data can remain in the encrypted database.",
                ),
                "forget-version" => Some("Permanently delete this history version?"),
                _ => None,
            };
            if let Some(text) = confirm
                && !gtk::confirm(text, "Continue")?
            {
                return Ok(());
            }
            payload.push_str(
                &if op == "attribute-delete" {
                    attrs[n].0
                } else {
                    n
                }
                .to_string(),
            );
        }
    }
    ensure!(db.current(), "Database changed. Reopen first.");
    let op = if op == "new-attribute" {
        "attribute"
    } else {
        op
    };
    let result = db.invoke(op, index, &payload)?;
    match op {
        "attribute-copy" => clipboard::guarded(result, settings)?,
        "extract" => gtk::info("Attachment", "Saved.")?,
        _ => {
            let mut next = decode(path, &result)?;
            next.session = db.session.take().into();
            *db = next;
        }
    }
    Ok(())
}
