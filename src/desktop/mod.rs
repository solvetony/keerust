mod advanced;
mod clipboard;
mod gpg;
mod gtk;
mod intent;
mod intent_handoff;
mod limits;
mod portal;
mod preferences;
mod protection;
mod yubikey;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use keerust::{
    keys::{Device, Factors},
    vault::{self, Memory},
};
use std::{
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
struct Credentials {
    pending: Option<yubikey::Pending>,
    password: Option<(vault::Locked<2048>, usize)>,
    keyfile: Option<PathBuf>,
    rqkey: Option<PathBuf>,
    slot: Option<u8>,
}

fn rqkey_warning(path: &Path) -> String {
    format!(
        "Database: {}\nRequired key: {}\nFolder: {}\n\nBack up the key securely. Close the database before moving the key to separate storage. Reopen with Choose RQKEY to check the backup.\n\nIf you lose every copy of the key, the database is unrecoverable, even with your password, KeeRust key file and YubiKey.",
        path.file_name().unwrap_or_default().to_string_lossy(),
        vault::rqkey_path(path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .display()
    )
}

fn create_keyfile(path: &Path) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("missing destination")?)?;
    let key = Zeroizing::new(rand::random::<[u8; 32]>());
    let encoded = Zeroizing::new(BASE64_STANDARD.encode(key.as_slice()));
    write!(
        file,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
        encoded.as_str()
    )?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn list_titles(data: &[u8], f: &mut Factors, gui: bool) -> Result<Zeroizing<String>> {
    catalog(data, f, gui, &mut |_| Ok(()))
}
fn catalog(
    data: &[u8],
    f: &mut Factors,
    gui: bool,
    progress: &mut dyn FnMut(u8) -> Result<()>,
) -> Result<Zeroizing<String>> {
    use std::fmt::Write;
    let mut out = Zeroizing::new(String::new());
    if gui {
        out.push_str(if vault::is_indexed(data) {
            "RQDBX 1.0\n"
        } else {
            "KDBX\n"
        });
    }
    let mut last = None;
    let info = vault::visit_catalog_with_progress(data, f, |i, total, group, title, icon| {
        let percent = (i.saturating_mul(100) / total.max(1)).min(99) as u8;
        if last != Some(percent) {
            progress(percent)?;
            last = Some(percent);
        }
        if gui {
            writeln!(
                out,
                "{i}\t{icon}\t{}\t{}",
                BASE64_STANDARD.encode(group),
                BASE64_STANDARD.encode(title)
            )?;
        } else {
            if i > 0 {
                out.push('\n');
            }
            write!(out, "{i}\t{title}")?;
        }
        Ok(())
    })?;
    if gui {
        writeln!(
            out,
            "name\t{}\t{}",
            BASE64_STANDARD.encode(info.name),
            BASE64_STANDARD.encode(keerust::keys::hash(data))
        )?;
        for group in info.groups {
            writeln!(out, "group\t{}", BASE64_STANDARD.encode(group))?;
        }
    }
    if last.is_some() {
        progress(100)?;
    }
    Ok(out)
}

type Driver = std::cell::RefCell<Option<Box<dyn Device>>>;
struct Shared<'a> {
    driver: &'a Driver,
    responded: bool,
}
impl Device for Shared<'_> {
    fn first(&mut self) -> Result<u32> {
        self.driver
            .borrow_mut()
            .as_mut()
            .context("Missing YubiKey")?
            .first()
    }
    fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> keerust::keys::Reply {
        let reply = self
            .driver
            .borrow_mut()
            .as_mut()
            .map_or(keerust::keys::Reply::Error, |t| t.send(slot, block, input));
        self.responded = matches!(reply, keerust::keys::Reply::Response(_));
        reply
    }
}
struct Material<'a> {
    password: Option<&'a str>,
    rqkey: Option<&'a Path>,
    file: Option<Zeroizing<Vec<u8>>>,
    slot: Option<u8>,
    payload: &'a str,
}
impl Material<'_> {
    fn factors<'a>(&'a self, device: &'a mut dyn Device) -> Factors<'a> {
        Factors {
            password: self.password,
            rqkey: self.rqkey.map(Path::to_owned),
            file: self.file.as_ref().map(|f| f.as_slice()),
            token: self.slot.map(|s| (device, s)),
        }
    }
}
fn destination(text: &str) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    Ok(std::ffi::OsString::from_vec(BASE64_STANDARD.decode(text)?).into())
}
fn material(raw: &[u8], gui: bool) -> Result<Material<'_>> {
    // Only relocated keys need a prefix. Leave the payload (including NULs) intact.
    let (rqkey, raw) = if let Some(rest) = raw.strip_prefix(b"rqkey\0") {
        let mut parts = rest.splitn(2, |b| *b == 0);
        let key = parts.next().unwrap_or_default();
        ensure!(!key.is_empty(), "Missing RQKEY path");
        (
            Some(Path::new(std::ffi::OsStr::from_bytes(key))),
            parts.next().context("Missing credentials")?,
        )
    } else {
        (None, raw)
    };
    let (password, keyfile, slot, title) = if gui {
        let mut fields = raw.splitn(5, |b| *b == 0);
        let mut field = || fields.next().context("missing worker field");
        let password = match field()? {
            b"1" => Some(std::str::from_utf8(field()?)?),
            b"2" => {
                field()?;
                None
            }
            _ => bail!("invalid password selection"),
        };
        let key = field()?;
        let slot = match field()? {
            b"" => None,
            b"1" => Some(1),
            b"2" => Some(2),
            _ => bail!("invalid slot"),
        };
        (
            password,
            (!key.is_empty()).then(|| Path::new(std::ffi::OsStr::from_bytes(key))),
            slot,
            std::str::from_utf8(field()?)?,
        )
    } else {
        let input = std::str::from_utf8(raw)?;
        let (pass, title) = input.split_once('\n').unwrap_or((input, ""));
        (Some(pass), None, None, title)
    };
    let mut bytes = Zeroizing::new(Vec::new());
    if let Some(key) = keyfile {
        let file = std::fs::File::open(key)?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "Select a regular key file");
        file.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= 16 * 1024 * 1024,
            "Key file is empty or exceeds 16 MiB"
        );
        ensure!(
            metadata.len() == bytes.len() as u64,
            "Key file size changed or read was incomplete. Select the file again."
        );
    }
    Ok(Material {
        password,
        rqkey,
        file: keyfile.map(|_| bytes),
        slot,
        payload: title,
    })
}
fn worker(
    action: &str,
    path: &Path,
    index: usize,
    raw: &[u8],
    gui: bool,
    connected: &mut Option<Box<dyn Device>>,
    relay: &mut portal::Relay<'_>,
) -> Result<Zeroizing<String>> {
    let (first, second) = if gui && matches!(action, "rekey" | "import") {
        raw.split_at_checked(index)
            .context("invalid master key envelope")?
    } else {
        (raw, &[][..])
    };
    let old = material(first, gui)?;
    let new = if second.is_empty() {
        None
    } else {
        Some(material(second, true)?)
    };
    let needs_token = old.slot.is_some() || new.as_ref().is_some_and(|m| m.slot.is_some());
    if needs_token && connected.is_none() {
        let mut token = yubikey::Token::open()?;
        token.connect()?;
        *connected = Some(Box::new(token) as Box<dyn Device>);
    }
    // Keep the live token for later commands; restore it on every exit path.
    let driver = std::cell::RefCell::new(connected.take());
    struct Restore<'a, 'b>(
        &'a std::cell::RefCell<Option<Box<dyn Device>>>,
        &'b mut Option<Box<dyn Device>>,
    );
    impl Drop for Restore<'_, '_> {
        fn drop(&mut self) {
            *self.1 = self.0.borrow_mut().take();
        }
    }
    let _restore = Restore(&driver, connected);
    let mut d1 = Shared {
        driver: &driver,
        responded: false,
    };
    let mut d2 = Shared {
        driver: &driver,
        responded: false,
    };
    let mut factors = old.factors(&mut d1);
    if action != "new" {
        factors.rqkey.get_or_insert_with(|| vault::rqkey_path(path));
    }
    let title = old.payload;
    if let Some(m) = new {
        let mut next = m.factors(&mut d2);
        let target = if action == "rekey" {
            vault::change_key(path, &mut factors, &mut next)?;
            path.to_owned()
        } else {
            let dest = destination(title)?;
            vault::import_file(&vault::read_database(path)?, &factors, &mut next, &dest)?;
            dest
        };
        return list_titles(&vault::read_database(target)?, &mut next, true);
    }
    use vault::Mutation;
    match action {
        "export" | "spreadsheet" if gui => {
            vault::export_csv_options(
                &vault::read_database(path)?,
                &mut factors,
                &destination(title)?,
                |group| !intent::hidden(group),
                action == "spreadsheet",
            )?;
            return Ok(Zeroizing::default());
        }
        "upgrade" | "upgrade-progress" if gui => {
            let source = vault::read_database(path)?;
            ensure!(!vault::is_indexed(&source), "Already RQDBX 1.0");
            vault::convert_with_progress(
                &source,
                &mut factors,
                &destination(title)?,
                vault::Format::Rqdbx,
                Memory::default(),
                |percent| {
                    if action == "upgrade-progress" {
                        relay(&[0xfe, percent])?;
                    }
                    Ok(())
                },
            )?;
            return Ok(Zeroizing::default());
        }
        "repair" if gui => {
            let dest = destination(title)?;
            vault::repair_copy(&vault::read_database(path)?, &mut factors, &dest)?;
            return list_titles(&vault::read_database(dest)?, &mut factors, true);
        }
        "rename" if gui => vault::modify(path, &mut factors, index, Mutation::Rename(title))?,
        "group-add" if gui => vault::modify(path, &mut factors, index, Mutation::GroupAdd(title))?,
        "group-rename" if gui => {
            vault::modify(path, &mut factors, index, Mutation::GroupRename(title))?
        }
        "group-remove" if gui => vault::modify(path, &mut factors, index, Mutation::GroupRemove)?,
        "clone" if gui => vault::modify(path, &mut factors, index, Mutation::Clone(title))?,
        "type-password" | "type-user" | "type-login" | "type-sequence" | "type-shared" if gui => {
            let (delay, sequence) = title.split_once('\0').map_or(
                Ok::<_, anyhow::Error>((0, title)),
                |(delay, sequence)| {
                    let delay = delay.parse::<u16>()?;
                    ensure!(delay <= 250, "Invalid typing delay");
                    Ok((delay, sequence))
                },
            )?;
            portal::login(
                &vault::read_database(path)?,
                &mut factors,
                index,
                match action {
                    "type-login" => "{TAB}{USERNAME}{TAB}{PASSWORD}",
                    "type-user" => "{TAB}{USERNAME}",
                    "type-password" => "{TAB}{PASSWORD}",
                    _ => sequence,
                },
                delay,
                (action == "type-shared").then_some(relay),
            )?;
            return Ok(Zeroizing::default());
        }
        "search" if gui => {
            let (snapshot, query) = title
                .split_once('\0')
                .context("Missing search fingerprint")?;
            let data = vault::read_database(path)?;
            ensure!(
                BASE64_STANDARD.encode(keerust::keys::hash(&data)) == snapshot,
                "Database changed. Reopen first."
            );
            let hits = vault::search_catalog(&data, &mut factors, query)?;
            ensure!(
                index.div_ceil(8) <= 128 * 1024,
                "Too many entries for a search response"
            );
            let mut bits = Zeroizing::new(vec![0u8; index.div_ceil(8)]);
            for i in hits {
                *bits.get_mut(i / 8).context("Search index out of range")? |= 1 << (i % 8);
            }
            return Ok(Zeroizing::new(BASE64_STANDARD.encode(&*bits)));
        }
        "summary" if gui => {
            return vault::entry_summary(&vault::read_database(path)?, &mut factors, index);
        }
        "copy" if gui => {
            ensure!(
                matches!(title, "Title" | "UserName" | "Password" | "URL" | "Notes"),
                "invalid clipboard field"
            );
            let data = vault::read_database(path)?;
            if vault::is_indexed(&data) {
                return vault::read_field_at(path, &mut factors, index, title);
            }
            return vault::read_field(&data, &mut factors, index, title);
        }
        "new" => {
            vault::create_rqdbx(&mut factors, path, Memory::default())?;
            if !gui {
                eprintln!("{}", rqkey_warning(path));
                vault::add_entry_at(
                    path,
                    &mut factors,
                    &[("Title", "New Entry"), ("UserName", ""), ("Password", "")],
                )?;
            }
        }
        "open" | "open-progress" => {}
        "resave-open-progress" if gui => {}
        "save" => {
            ensure!(!title.trim().is_empty(), "empty title");
            let edit = vault::Edit {
                index,
                field: "Title",
                value: title,
            };
            let data = vault::read_database(path)?;
            if vault::is_indexed(&data) {
                vault::edit_field_at(path, &mut factors, edit)?;
            } else {
                vault::rewrite(&data, &mut factors, path, false, Some(edit))?;
            }
            if !gui {
                return Ok(Zeroizing::new(title.to_owned()));
            }
        }
        "edit" if gui => {
            let mask = *title.as_bytes().first().context("No edit selected")?;
            ensure!(mask <= 31 && mask & 1 == 1, "Invalid field selection");
            let values = title[1..].split('\0').collect::<Vec<_>>();
            ensure!(
                values.len() == 5 && !values[0].trim().is_empty(),
                "Invalid entry"
            );
            let changes: Vec<_> = ["Title", "UserName", "Password", "URL", "Notes"]
                .into_iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(i, name)| (name, values[i]))
                .collect();
            if vault::is_indexed(&vault::read_database(path)?) {
                vault::edit_fields_at(path, &mut factors, index, &changes)?;
            } else {
                vault::modify(path, &mut factors, index, Mutation::Edit(&changes))?;
            }
        }
        "gpg-add" | "gpg-password" | "gpg-classes" | "gpg-read" | "gpg-delete" if gui => {
            let (snapshot, title) = title.split_once('\0').context("Missing vault snapshot")?;
            let source = vault::read_database(path)?;
            ensure!(
                BASE64_STANDARD.encode(keerust::keys::hash(&source)) == snapshot,
                "Database changed. Reopen first."
            );
            if action == "gpg-classes" {
                use std::fmt::Write as _;
                let mut classes = Zeroizing::new(String::new());
                vault::visit_group_field(&source, &mut factors, title, gpg::PUBLIC, |i, key| {
                    if let Ok(pq) = gpg::post_quantum(key) {
                        writeln!(classes, "{i}\t{}", u8::from(pq))?;
                    }
                    Ok(())
                })?;
                return Ok(classes);
            }
            if action == "gpg-read" {
                ensure!(
                    matches!(title, gpg::PUBLIC | gpg::PRIVATE | "Password"),
                    "Invalid key field"
                );
                return vault::read_field(&source, &mut factors, index, title);
            }
            if action == "gpg-delete" {
                vault::modify_snapshot(path, &mut factors, index, Mutation::Remove, &source)?;
            } else if action == "gpg-password" {
                let mut fields = title.splitn(3, '\0');
                let fingerprint = fields.next().context("Missing fingerprint")?;
                let old = fields.next().context("Missing current key password")?;
                let new = fields.next().context("Missing new key password")?;
                let stored = if old.is_empty() {
                    vault::read_field(&source, &mut factors, index, "Password").unwrap_or_default()
                } else {
                    Zeroizing::default()
                };
                let old = if old.is_empty() { stored.as_str() } else { old };
                let key = vault::read_field(&source, &mut factors, index, gpg::PRIVATE)?;
                let rewrapped = gpg::change_password(key.as_bytes(), fingerprint, old, new)?;
                vault::modify_snapshot(
                    path,
                    &mut factors,
                    index,
                    Mutation::Edit(&[(gpg::PRIVATE, &rewrapped), ("Password", new)]),
                    &source,
                )?;
            } else {
                let (name, keys) = title.split_once('\0').context("Missing OpenPGP key")?;
                let (public, rest) = keys.split_once('\0').context("Missing public key")?;
                let (secret, pass) = rest.split_once('\0').context("Missing key password")?;
                let mut fields = vec![("Title", name), (gpg::PUBLIC, public)];
                if !secret.is_empty() {
                    fields.push((gpg::PRIVATE, secret));
                    fields.push(("Password", pass));
                }
                let change = if index == 0 {
                    Mutation::AddInNewGroup(gpg::GROUP, &fields)
                } else {
                    Mutation::Add(&fields)
                };
                vault::modify_snapshot(path, &mut factors, index, change, &source)?;
            }
        }
        "intent-update" if gui => {
            vault::modify(
                path,
                &mut factors,
                index,
                Mutation::Edit(&[("Password", title)]),
            )?;
        }
        "intent-save" if gui => {
            vault::modify(
                path,
                &mut factors,
                0,
                Mutation::AddInNewGroup(
                    intent::GROUP,
                    &[("Title", intent::ENTRY), ("Password", title)],
                ),
            )?;
        }
        "add" if gui => {
            let fields = title.split('\0').collect::<Vec<_>>();
            ensure!(
                fields.len() == 5 && !fields[0].trim().is_empty(),
                "An entry needs a title"
            );
            let fields = [
                ("Title", fields[0]),
                ("UserName", fields[1]),
                ("Password", fields[2]),
                ("URL", fields[3]),
                ("Notes", fields[4]),
            ];
            if index == 0 && vault::is_indexed(&vault::read_database(path)?) {
                vault::add_entry_at(path, &mut factors, &fields)?;
            } else {
                vault::modify(path, &mut factors, index, Mutation::Add(&fields))?;
            }
        }
        "delete" if gui => {
            if vault::is_indexed(&vault::read_database(path)?) {
                vault::remove_entry_at(path, &mut factors, index)?;
            } else {
                vault::modify(path, &mut factors, index, Mutation::Remove)?;
            }
        }
        _ if gui => return advanced::worker(action, path, &mut factors, index, title),
        _ => bail!("unknown database action"),
    }
    let data = vault::read_database(path)?;
    let result = match action {
        "resave-open-progress" => (|| {
            vault::resave_gzip_rqdbx(&data, &mut factors, path, |percent| relay(&[0xfe, percent]))?;
            let result = list_titles(&vault::read_database(path)?, &mut factors, gui)?;
            relay(&[0xfe, 100])?;
            Ok(result)
        })(),
        "open-progress" => catalog(&data, &mut factors, gui, &mut |percent| {
            relay(&[0xfe, percent])
        }),
        _ => list_titles(&data, &mut factors, gui),
    };
    if matches!(action, "open" | "open-progress" | "resave-open-progress")
        && let Some(slot) = old.slot
    {
        return result.with_context(|| {
            let response = if d1.responded {
                "Response received"
            } else {
                "No response received"
            };
            let password = match old.password {
                None => "disabled",
                Some("") => "empty",
                Some(_) => "enabled",
            };
            let key = old.file.as_ref().map_or_else(
                || "disabled".to_owned(),
                |bytes| {
                    format!(
                        "{} bytes, {}",
                        bytes.len(),
                        keerust::keys::file_key_format(bytes)
                    )
                },
            );
            format!(
                "YubiKey slot {slot} selected. {response}.\nPassword {password}.\nKey file {key}.\n"
            )
        });
    }
    result
}

struct Database {
    path: PathBuf,
    indexed: bool,
    fingerprint: [u8; 32],
    rows: Zeroizing<Vec<(usize, String, String, usize)>>,
    query: std::cell::RefCell<Zeroizing<String>>,
    hits: std::cell::RefCell<Zeroizing<Vec<u8>>>,
    selection: std::cell::Cell<Option<usize>>,
    group: Option<usize>,
    names: Zeroizing<Vec<String>>,
    name: Zeroizing<String>,
    session: std::cell::RefCell<Option<SessionWorker>>,
}
impl Database {
    fn current(&self) -> bool {
        vault::read_database(&self.path)
            .is_ok_and(|bytes| keerust::keys::hash(&bytes) == self.fingerprint)
    }

    fn invoke(&self, action: &str, index: usize, title: &str) -> Result<Zeroizing<Vec<u8>>> {
        let mut guard = self.session.borrow_mut();
        let worker = guard.as_mut().context("database session closed")?;
        ensure!(
            worker.path == self.path,
            "Database session path changed. Reopen the database."
        );
        if matches!(action, "upgrade" | "intent-save" | "intent-update") {
            use std::os::fd::AsFd;
            let output = rustix::io::dup(worker.output_fd()?)?;
            let (command, caption, stage) = if action == "upgrade" {
                (
                    "upgrade-progress",
                    c"Upgrade to RQDBX",
                    "Upgrading database",
                )
            } else {
                (action, c"IntentAIOps", "Saving vault credentials")
            };
            worker.send(command, index, title)?;
            let result =
                gtk::operation_progress(output.as_fd(), caption, stage, || worker.receive());
            if gtk::idle_lock_pending() {
                guard.take();
            }
            return result;
        }
        worker.call(action, index, title)
    }

    fn auto_type(
        &self,
        index: usize,
        sequence: &str,
        settings: &Settings,
        window: &gtk::Dialog,
    ) -> Result<()> {
        if gtk::wayland() {
            clipboard::restore()?;
        }
        let op = if gtk::wayland() && clipboard::shared() {
            "type-shared"
        } else {
            "type-sequence"
        };
        let timed;
        let sequence = if settings.key_delay > 0 {
            timed = Zeroizing::new(format!("{}\0{sequence}", settings.key_delay));
            timed.as_str()
        } else {
            sequence
        };
        window.hide();
        self.invoke(op, index, sequence).map(drop)
    }

    fn encrypted_copy(&self, dest: &Path) -> Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(dest.parent().context("destination")?)?;
        let bytes = vault::read_database(&self.path)?;
        ensure!(
            keerust::keys::hash(&bytes) == self.fingerprint,
            "Database changed. Reopen before copying."
        );
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(dest)?;
        Ok(())
    }

    fn clear_session(&self) {
        self.session.borrow_mut().take();
    }

    fn visible(&self, recursive: bool) -> impl Iterator<Item = &(usize, String, String, usize)> {
        self.rows.iter().filter(move |(_, group, _, _)| {
            if intent::hidden(group) {
                return false;
            }
            self.group.is_none_or(|i| {
                self.names.get(i).is_some_and(|parent| {
                    group == parent
                        || (recursive
                            && group
                                .strip_prefix(parent)
                                .is_some_and(|tail| tail.starts_with('/')))
                })
            })
        })
    }
}
struct WorkerInput {
    slot: Option<u8>,
    pending: Option<yubikey::Pending>,
    bytes: vault::Locked<65536>,
    len: usize,
}

impl WorkerInput {
    fn append(&mut self, credentials: Credentials, title: &str) -> Result<()> {
        if self.pending.is_none() {
            self.pending = credentials.pending;
        }
        let mut out = std::io::Cursor::new(&mut self.bytes[self.len..]);
        if let Some(path) = credentials.rqkey {
            out.write_all(b"rqkey\0")?;
            out.write_all(path.as_os_str().as_bytes())?;
            out.write_all(&[0])?;
        }
        if let Some((pass, n)) = credentials.password {
            out.write_all(b"1\0")?;
            out.write_all(&pass[..n])?;
        } else {
            out.write_all(b"2\0")?;
        }
        out.write_all(&[0])?;
        if let Some(key) = credentials.keyfile {
            out.write_all(key.as_os_str().as_bytes())?;
        }
        out.write_all(&[0])?;
        if let Some(slot) = credentials.slot {
            out.write_all(&[b'0' + slot])?;
        }
        out.write_all(&[0])?;
        out.write_all(title.as_bytes())?;
        self.len += out.position() as usize;
        Ok(())
    }
}

fn encode(credentials: Credentials, title: &str) -> Result<WorkerInput> {
    let mut input = WorkerInput {
        slot: credentials.slot,
        pending: None,
        bytes: vault::Locked::new()?,
        len: 0,
    };
    input.append(credentials, title)?;
    Ok(input)
}
fn worker_command() -> Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env("KEERUST_PARENT_PID", std::process::id().to_string());
    Ok(command)
}
fn bind_worker(parent: u32) -> Result<()> {
    use rustix::process::{
        Signal, getppid, parent_process_death_signal, set_parent_process_death_signal,
    };
    set_parent_process_death_signal(Some(Signal::KILL))?;
    ensure!(
        parent_process_death_signal()? == Some(Signal::KILL)
            && getppid().is_some_and(|p| p.as_raw_nonzero().get() as u32 == parent),
        "Worker parent unavailable"
    );
    Ok(())
}
fn request(
    action: &str,
    path: &Path,
    index: usize,
    mut input: WorkerInput,
) -> Result<Zeroizing<Vec<u8>>> {
    clipboard::clear_value();
    let slot = input.slot;
    let prompt = input
        .pending
        .as_ref()
        .zip(slot)
        .map(|(key, slot)| key.prompt(slot));
    let (mut child, sent) = if let Some(mut pending) = input.pending.take() {
        // Reuse the detected key; the helper stays alive for later calls.
        let value = pending.call(action, path, index, &input.bytes[..input.len])?;
        drop(pending);
        return Ok(value);
    } else {
        let mut child = worker_command()?
            .args(["--desktop", "database", action])
            .arg(path)
            .arg(index.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .context("missing worker pipe")?
            .write_all(&input.bytes[..input.len]);
        (child, sent)
    };
    drop(input);

    if matches!(
        action,
        "type-password" | "type-user" | "type-login" | "type-sequence"
    ) {
        sent?;
        ensure!(
            gtk::wait(
                child,
                "Approve keyboard access and focus the destination. Cancel to stop."
            )?,
            "Auto-Type cancelled or unavailable. Check the factors and protected login fields."
        );
        return Ok(Zeroizing::default());
    }
    if matches!(action, "upgrade" | "summary") || (action == "open" && slot.is_some()) {
        let mut message = if action == "upgrade" {
            String::from("Creating and verifying an RQDBX 1.0 copy…")
        } else if action == "summary" {
            String::from("Opening selected entry…")
        } else {
            String::from("Opening database…")
        };
        if let Some(slot) = slot {
            let step =
                prompt.unwrap_or("Allow USB access if prompted. Touch the key if it blinks.");
            message.push_str(&format!("\nYubiKey slot {slot}. {step}"));
        }
        if let Err(e) = gtk::await_output(
            child.stdout.as_ref().context("Missing worker output")?,
            &message,
            "Operation cancelled",
        ) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    let output = child.wait_with_output()?;
    sent?;
    if !output.status.success() {
        bail!(
            "{}",
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .trim_start_matches("Error: ")
        );
    }
    let raw = Zeroizing::new(output.stdout);
    Ok(raw)
}
/// Decode a worker/helper payload, treating a leading 0xff as an error frame.
fn decode_payload(raw: &[u8]) -> Result<&str> {
    if raw.first() == Some(&0xff) {
        bail!(
            "{}",
            String::from_utf8_lossy(&raw[1..])
                .trim()
                .trim_start_matches("Error: ")
        );
    }
    Ok(std::str::from_utf8(raw)?)
}

fn decode(path: &Path, raw: &[u8]) -> Result<Database> {
    let mut lines = decode_payload(raw)?.lines();
    let indexed = lines.next().context("Missing database format")? == "RQDBX 1.0";
    let mut rows = Zeroizing::new(Vec::new());
    let mut name = String::new();
    let mut fingerprint = None;
    let mut names = Zeroizing::new(Vec::new());
    for line in lines {
        if let Some(v) = line.strip_prefix("name\t") {
            let (v, digest) = v.split_once('\t').context("missing snapshot")?;
            fingerprint = Some(BASE64_STANDARD.decode(digest)?.as_slice().try_into()?);
            name = String::from_utf8(BASE64_STANDARD.decode(v)?)?;
            continue;
        }
        if let Some(v) = line.strip_prefix("group\t") {
            names.push(String::from_utf8(BASE64_STANDARD.decode(v)?)?);
            continue;
        }

        let mut parts = line.split('\t');
        let i = parts.next().context("entry index")?.parse()?;
        let icon = parts.next().context("missing entry icon")?.parse()?;
        let mut next = || -> Result<String> {
            Ok(String::from_utf8(
                BASE64_STANDARD.decode(parts.next().context("missing field")?)?,
            )?)
        };
        rows.push((i, next()?, next()?, icon));
    }
    Ok(Database {
        path: path.to_owned(),
        indexed,
        fingerprint: fingerprint.context("missing snapshot")?,
        rows,
        query: Default::default(),
        hits: Default::default(),
        selection: Default::default(),
        group: None,
        names,
        name: Zeroizing::new(name),
        session: std::cell::RefCell::new(None),
    })
}

fn builtin_autotype(action: &str, tab: bool) -> &'static str {
    match (action, tab) {
        ("EntryAutoTypeUsername", false) => "{USERNAME}",
        ("EntryAutoTypeUsername", true) => "{TAB}{USERNAME}",
        ("EntryAutoTypePassword", false) => "{PASSWORD}",
        ("EntryAutoTypePassword", true) => "{TAB}{PASSWORD}",
        (_, false) => "{USERNAME}{TAB}{PASSWORD}",
        (_, true) => "{TAB}{USERNAME}{TAB}{PASSWORD}",
    }
}

#[test]
fn built_in_autotype_respects_initial_tab() {
    for action in [
        "EntryAutoTypeUsername",
        "EntryAutoTypePassword",
        "EntryAutoType",
    ] {
        let focused = builtin_autotype(action, false);
        assert!(!focused.starts_with("{TAB}"));
        assert_eq!(
            builtin_autotype(action, true).strip_prefix("{TAB}"),
            Some(focused)
        );
    }
}

struct Settings {
    limits: vault::FileLimits,
    gpg_limit_mb: u16,
    toolbar: bool,
    search_enter: bool,
    autotype_tab: bool,
    hide_intentaiops: bool,
    hide_gpg_master: bool,
    hide_rqkey_hide: bool,
    timeout: u32,
    idle: u32,
    key_delay: u16,
    session_minutes: u32,
    reveal_seconds: u32,
    show_group: bool,
    backup_upgrade: bool,
    lock_on_removal: bool,
    length: usize,
    symbols: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            limits: vault::DEFAULT_LIMITS,
            gpg_limit_mb: 100,
            toolbar: true,
            search_enter: false,
            autotype_tab: false,
            hide_intentaiops: false,
            hide_gpg_master: false,
            hide_rqkey_hide: false,
            timeout: 10,
            idle: 300,
            key_delay: 0,
            session_minutes: 0,
            reveal_seconds: 15,
            show_group: true,
            backup_upgrade: false,
            lock_on_removal: false,
            length: 24,
            symbols: true,
        }
    }
}
fn activate(opened: &mut Option<Database>, tabs: &mut Vec<Database>, db: Database) {
    tabs.retain(|other| other.path != db.path);
    if let Some(old) = opened.replace(db)
        && opened.as_ref().is_some_and(|new| old.path != new.path)
    {
        tabs.push(old)
    }
}

/// Move the session worker when a refreshed `Database` replaces the same file.
fn inherit_session(old: &Option<Database>, new: &mut Database) {
    if let Some(old) = old
        && old.path == new.path
        && let Some(worker) = old.session.borrow_mut().take()
    {
        if old.names.as_slice() == new.names.as_slice() {
            new.group = old.group;
        }
        if old.rows.len() == new.rows.len() {
            new.selection.set(old.selection.get());
        }
        *new.session.borrow_mut() = Some(worker);
    }
}
pub(super) fn run(mode: Option<String>) -> Result<()> {
    if mode.is_some()
        && let Some(parent) = std::env::var_os("KEERUST_PARENT_PID")
    {
        bind_worker(parent.to_str().context("Invalid parent")?.parse()?)?;
    }
    let warning = protection::warning();
    if matches!(
        mode.as_deref(),
        Some("worker" | "database" | "session" | "detect-yubikey")
    ) {
        vault::set_file_limits(limits::load(&limits::path()?)?)?;
    }
    match mode.as_deref() {
        Some(mode @ ("clipboard" | "permissions")) => {
            return clipboard::worker(mode == "permissions");
        }
        Some("intent-read") => return intent::read_worker(),
        Some("yubikey-broker") => return yubikey::broker::run(),
        Some("detect-yubikey") => return yubikey::scan(),
        Some(kind @ ("worker" | "database")) => {
            let mut args = std::env::args_os().skip(3);
            let action = args.next().context("missing action")?;
            let path = PathBuf::from(args.next().context("missing database path")?);
            let index = args
                .next()
                .context("missing index")?
                .to_string_lossy()
                .parse()?;
            let mut raw = vault::Locked::<65537>::new()?;
            let mut used = 0;
            let stdin = std::io::stdin();
            loop {
                match rustix::io::read(&stdin, &mut raw[used..]) {
                    Ok(0) => break,
                    Ok(n) => used += n,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                ensure!(used < raw.len(), "input exceeds limit");
            }
            let mut device = None;
            let value = worker(
                action.to_str().unwrap_or_default(),
                &path,
                index,
                &raw[..used],
                kind == "database",
                &mut device,
                &mut |_| bail!("Interactive session required"),
            )?;
            drop(raw);
            std::io::stdout().write_all(value.as_bytes())?;
            return Ok(());
        }
        Some("session") => {
            let mut args = std::env::args_os().skip(3);
            let path = PathBuf::from(args.next().context("missing database path")?);
            return session_loop(&path);
        }
        Some(mode @ ("portal" | "shortcut" | "login")) => return portal::run(mode),
        None => {}
        _ => bail!("unknown desktop mode"),
    }
    gtk::init()?;
    let mut opened: Option<Database> = None;
    let mut tabs = Vec::<Database>::new();
    let config = limits::path()?;
    let mut settings = Settings {
        limits: limits::load(&config)?,
        ..Default::default()
    };
    let prefs = config.with_file_name("preferences.ini");
    if let Err(e) = preferences::load(&prefs, &mut settings) {
        gtk::info("Preferences", &e.to_string())?;
    }
    let width_path = config.with_file_name("group-width");
    if let Ok(width) = std::fs::read_to_string(&width_path)
        && let Ok(width @ 112..=1600) = width.trim().parse()
    {
        gtk::GROUP_WIDTH.set(width);
    }
    vault::set_file_limits(settings.limits)?;
    gtk::configure_security(&settings);
    let automatic = gtk::wayland() && clipboard::automatic();
    let mut message = if automatic && clipboard::startup().is_err() {
        "Desktop access unavailable. Manage it in Settings → Permissions."
    } else {
        ""
    };
    if settings.lock_on_removal || (clipboard::automatic() && !gtk::wayland()) {
        yubikey::monitor();
    }
    loop {
        // Only auto-lock when a database is actually open.
        if gtk::take_idle_lock() && (opened.is_some() || !tabs.is_empty()) {
            clipboard::clear();
            if let Some(db) = &opened {
                db.clear_session();
            }
            for db in &tabs {
                db.clear_session();
            }
            opened = None;
            tabs.clear();
            gtk::session_closed();
            message = "Locked.";
        }
        if opened.is_some() {
            gtk::session_started();
        } else {
            gtk::session_closed();
        }
        let previous_width = gtk::GROUP_WIDTH.get();
        let ((action, selected), window) =
            gtk::main_window(opened.as_ref(), message, &settings, &tabs)?;
        let width = gtk::GROUP_WIDTH.get();
        if previous_width != width
            && let Err(error) = preferences::save_width(&width_path, width)
        {
            gtk::info("Cannot save group width", &error.to_string())?;
        }
        let action = if action == "Wait for Auto-Type shortcut" {
            if !gtk::shortcut()? {
                message = "Shortcut unavailable or cancelled.";
                continue;
            }
            "EntryAutoType"
        } else {
            action
        };
        match action {
            "MemoryProtection" => {
                gtk::memory_warning(
                    warning.unwrap_or(
                        "Full-process memory locking is active for this KeeRust process.",
                    ),
                )?;
            }
            "EntryAutoType"
            | "EntryAutoTypeUsername"
            | "EntryAutoTypePassword"
            | "EntryAutoTypeCustom"
            | "EntryOpenUrl" => {
                let (Some(db), Some(index)) = (&opened, selected) else {
                    continue;
                };
                let sequence;
                let (op, field) = match action {
                    "EntryOpenUrl" => ("copy", "URL"),
                    "EntryAutoTypeCustom" => {
                        let Some(input) = gtk::prompt(
                            "Use {USERNAME}, {PASSWORD}, {TAB 2} or {DELAY 200}. No Enter.",
                            "{USERNAME}{TAB}{PASSWORD}",
                        )?
                        else {
                            continue;
                        };
                        sequence = input;
                        ("type-sequence", sequence.as_str())
                    }
                    _ => (
                        "type-sequence",
                        builtin_autotype(action, settings.autotype_tab),
                    ),
                };
                if !db.current() {
                    gtk::info(
                        "Database changed",
                        "Reopen this database before using the selection.",
                    )?;
                    continue;
                }
                let result = if op == "copy" {
                    db.invoke("copy", index, field)
                        .and_then(|value| gtk::open_url(decode_payload(&value)?))
                } else {
                    db.auto_type(index, field, &settings, &window)
                };
                match result {
                    Ok(()) => {
                        message = "Ready";
                    }
                    Err(e) => gtk::info("Entry", &e.to_string())?,
                }
            }
            "Fields, files and history…" => {
                if let (Some(db), Some(i)) = (&mut opened, selected)
                    && let Err(e) = advanced::run(db, i, &settings, 0)
                {
                    gtk::info("Advanced entry", &e.to_string())?;
                }
                message = "Ready";
            }
            "ClearClipboard" => {
                clipboard::clear_value();
                message = "KeeRust clipboard cleared.";
            }
            "DatabaseNew" | "DatabaseOpen" => {
                let new = action == "DatabaseNew";
                let Some(path) = gtk::choose(new, false)? else {
                    continue;
                };
                let resave = !new
                    && vault::gzip_rqdbx_candidate(&path).unwrap_or(false)
                    && gtk::confirm(
                        "This .rqdbx file uses a gzip-compressed KDBX stream. Resave it as uncompressed RQDBX 1.0? This replaces the database and creates a required .rqkey next to it. Cancel to open without resaving.",
                        "Resave and open",
                    )?;
                let Some(db) = gtk::master_dialog(&path, new, None, |key, progress| {
                    let mut session = SessionWorker::start(&path, key)?;
                    let raw = if new {
                        session.call("new", 0, "")?
                    } else {
                        let (command, stage) = if resave {
                            ("resave-open-progress", "Resaving database")
                        } else {
                            ("open-progress", "Loading entries")
                        };
                        session.send(command, 0, "")?;
                        let mut result = None;
                        if !progress.wait_until(|| {
                            while session.ready()? {
                                let frame = session.receive()?;
                                if let [0xfe, percent @ 0..=100] = frame.as_slice() {
                                    progress.show(stage, *percent);
                                    if *percent == 0 || *percent == 100 {
                                        return Ok(false);
                                    }
                                } else {
                                    result = Some(frame);
                                    return Ok(true);
                                }
                            }
                            Ok(false)
                        })? {
                            return Ok(None);
                        }
                        result.context("Missing catalog")?
                    };
                    let db = decode(&path, &raw)?;
                    *db.session.borrow_mut() = Some(session);
                    Ok(Some(db))
                })?
                else {
                    continue;
                };
                activate(&mut opened, &mut tabs, db);
                if new || resave {
                    gtk::info("Protect your RQKEY", &rqkey_warning(&path))?;
                }
                message = "Database open";
            }
            "UpgradeRqdbx" => {
                let Some(db) = opened.as_ref() else { continue };
                let suggested = std::ffi::CString::new(
                    db.path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .unwrap_or("Database"),
                )?;
                let Some(dest) = gtk::rqdbx_destination(
                    c"Choose a folder for the upgraded RQDBX database and key",
                    &suggested,
                )?
                else {
                    continue;
                };
                if !db.current() {
                    gtk::info(
                        "Upgrade to RQDBX",
                        "The source changed. Reopen it before upgrading.",
                    )?;
                    continue;
                }
                if settings.backup_upgrade {
                    let Some(backup) = gtk::file(
                        true,
                        c"Save encrypted backup before upgrading",
                        c"Database backup",
                    )?
                    else {
                        continue;
                    };
                    if backup == dest || backup == vault::rqkey_path(&dest) {
                        gtk::info(
                            "Backup",
                            "Choose a backup path different from the new database and its .rqkey file.",
                        )?;
                        continue;
                    }
                    if let Err(error) = db.encrypted_copy(&backup) {
                        gtk::info("Cannot save encrypted backup", &error.to_string())?;
                        continue;
                    }
                }
                let destination = BASE64_STANDARD.encode(dest.as_os_str().as_bytes());
                window.hide();
                match db.invoke("upgrade", 0, &destination) {
                    Ok(_) => {
                        gtk::info("Protect your RQKEY", &rqkey_warning(&dest))?;
                        message = "RQDBX copy verified. The original database is still open.";
                    }
                    Err(e) => gtk::info("Upgrade to RQDBX", &e.to_string())?,
                }
            }
            "ImportKeePass1" | "RepairDatabase" | "ExportCsv" | "ChangeMasterKey" => {
                let path = if matches!(action, "ImportKeePass1" | "RepairDatabase") {
                    let Some(source) = gtk::file(
                        false,
                        if action == "ImportKeePass1" {
                            c"Open KeePass 1 database"
                        } else {
                            c"Open database to repair"
                        },
                        c"",
                    )?
                    else {
                        continue;
                    };
                    source
                } else {
                    let Some(db) = opened.as_ref() else { continue };
                    db.path.clone()
                };
                let spreadsheet = if action == "ExportCsv" {
                    let Some(mode) = gtk::csv_format() else {
                        continue;
                    };
                    mode
                } else {
                    false
                };
                let dest = if action == "ChangeMasterKey" {
                    path.clone()
                } else if action == "ImportKeePass1" {
                    let Some(dest) = gtk::rqdbx_destination(
                        c"Choose a folder for the imported RQDBX database and key",
                        c"Imported",
                    )?
                    else {
                        continue;
                    };
                    dest
                } else {
                    let (caption, default) = match action {
                        "ExportCsv" => (c"Export unencrypted CSV", c"Entries.csv"),
                        _ => (c"Save repaired copy", c"Repaired"),
                    };
                    let Some(dest) = gtk::file(true, caption, default)? else {
                        continue;
                    };
                    dest
                };
                let Some(key) = gtk::credentials(&path, false)? else {
                    continue;
                };
                let mut input = encode(key, &BASE64_STANDARD.encode(dest.as_os_str().as_bytes()))?;
                let size = input.len;
                let op = match action {
                    "ExportCsv" if spreadsheet => "spreadsheet",
                    "ExportCsv" => "export",
                    "RepairDatabase" => "repair",
                    _ => {
                        let Some(next) = gtk::credentials(&dest, true)? else {
                            continue;
                        };
                        input.append(next, "")?;
                        if action == "ImportKeePass1" {
                            "import"
                        } else {
                            "rekey"
                        }
                    }
                };
                if matches!(op, "rekey" | "export" | "spreadsheet")
                    && opened.as_ref().is_some_and(|db| !db.current())
                {
                    gtk::info(
                        "Database changed",
                        "Reopen this database before continuing.",
                    )?;
                    continue;
                }
                match request(op, &path, size, input) {
                    Ok(_) if matches!(op, "export" | "spreadsheet") => {
                        message = "Unencrypted CSV exported."
                    }
                    Ok(data) => {
                        if op == "import" {
                            gtk::info("Protect your RQKEY", &rqkey_warning(&dest))?;
                        }
                        activate(&mut opened, &mut tabs, decode(&dest, &data)?);
                        message = "Database verified.";
                    }
                    Err(e) => gtk::info("Database", &e.to_string())?,
                }
            }
            "IntentAIOps (SSH Connection)" => {
                if settings.hide_intentaiops {
                    continue;
                }
                if let Err(error) = intent::run(&mut opened, &window) {
                    gtk::info("IntentAIOps SSH", &error.to_string())?;
                }
            }
            "RqkeyHide" => {
                if let Err(error) = gtk::rqkey_hide::run(&window) {
                    gtk::info("RQKey Hide", &format!("{error:#}"))?;
                }
            }
            "GpgMaster" | "EntryEdit"
                if action == "GpgMaster"
                    || opened
                        .as_ref()
                        .zip(selected)
                        .is_some_and(|(db, index)| gpg::is_key(db, index)) =>
            {
                if let Some(db) = &mut opened
                    && let Err(error) = gtk::gpg_master::run(
                        db,
                        &settings,
                        if action == "GpgMaster" {
                            None
                        } else {
                            selected
                        },
                    )
                {
                    gtk::info("GPG Master", &error.to_string())?;
                }
            }
            "EntryEdit"
            | "EntryNew"
            | "EntryDelete"
            | "EntryClone"
            | "GroupNew"
            | "GroupEdit"
            | "GroupDelete"
            | "ChangeDatabaseSettings" => {
                let Some(db) = &opened else { continue };
                let index = if action == "EntryNew" || action == "ChangeDatabaseSettings" {
                    db.group.unwrap_or_default()
                } else if let Some(index) = selected {
                    index
                } else {
                    continue;
                };
                let change = |op: &str, input: &str| {
                    ensure!(db.current(), "Database changed. Reopen it before saving.");
                    db.invoke(op, index, input)
                };
                let save = |input: &str| {
                    let op = if action == "EntryNew" { "add" } else { "edit" };
                    match change(op, input) {
                        Err(error) if db.current() && !gtk::idle_lock_pending() => {
                            gtk::info(
                                "Could not save the entry",
                                &format!("{error}\nYour changes are still in the editor."),
                            )?;
                            Ok(None)
                        }
                        result => result.map(Some),
                    }
                };
                let result = match action {
                    "GroupNew" | "GroupEdit" | "ChangeDatabaseSettings" | "EntryClone" => {
                        let (op, label, initial) = match action {
                            "GroupNew" => ("group-add", "New group name", ""),
                            "GroupEdit" => (
                                "group-rename",
                                "Group name",
                                db.names
                                    .get(index)
                                    .and_then(|g| g.rsplit('/').next())
                                    .unwrap_or_default(),
                            ),
                            "EntryClone" => (
                                "clone",
                                "New title • Copies current fields and icon only",
                                "Copy",
                            ),
                            _ => ("rename", "Database name", db.name.as_str()),
                        };
                        let Some(value) = gtk::prompt(label, initial)? else {
                            continue;
                        };
                        change(op, &value)
                    }
                    "GroupDelete" => {
                        let Some(group) = db.names.get(index).filter(|_| index > 0) else {
                            continue;
                        };
                        if !gtk::confirm(
                            &format!(
                                "Permanently delete “{group}”, its nested groups and all their entries?"
                            ),
                            "Delete group",
                        )? {
                            continue;
                        }
                        change("group-remove", "")
                    }
                    "EntryDelete" => {
                        let Some(row) = db.rows.iter().find(|r| r.0 == index) else {
                            continue;
                        };
                        if !gtk::confirm(
                            &format!("Permanently delete “{}” in “{}”?", row.2, row.1),
                            "Delete entry",
                        )? {
                            continue;
                        }
                        change("delete", "")
                    }
                    "EntryNew" => match gtk::entry_with_actions(None, &settings, None, save) {
                        Ok(Some(gtk::EntryAction::Save(data))) => Ok(data),
                        Ok(_) => continue,
                        Err(e) => Err(e),
                    },
                    _ => {
                        if !db.current() {
                            gtk::info(
                                "Database changed",
                                "Reopen this database before viewing the entry.",
                            )?;
                            continue;
                        }
                        let summary = match db.invoke("summary", index, "") {
                            Ok(summary) => summary,
                            Err(e) => {
                                gtk::info("View entry", &e.to_string())?;
                                continue;
                            }
                        };
                        let fields = decode_payload(&summary)?
                            .split('\0')
                            .collect::<Vec<_>>()
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("Invalid entry summary"))?;
                        match gtk::entry_with_actions(
                            Some(fields),
                            &settings,
                            Some((db, index, &window)),
                            save,
                        ) {
                            Ok(Some(gtk::EntryAction::Save(values))) => Ok(values),
                            Ok(Some(gtk::EntryAction::Advanced(page))) => {
                                drop(summary);
                                if let Some(db) = &mut opened
                                    && let Err(e) = advanced::run(db, index, &settings, page)
                                {
                                    gtk::info("Fields, files and history", &e.to_string())?;
                                }
                                continue;
                            }
                            Ok(None) => continue,
                            Err(e) => Err(e),
                        }
                    }
                };
                match result {
                    Ok(raw) => match decode(&db.path, &raw) {
                        Ok(updated) => {
                            let mut updated = updated;
                            inherit_session(&opened, &mut updated);
                            opened = Some(updated);
                            message = "Changes saved."
                        }
                        Err(e) => gtk::info(
                            "Save database",
                            &format!("Could not verify the change. Reopen before retrying.\n{e}"),
                        )?,
                    },
                    Err(e) => gtk::info(
                        "Save database",
                        &format!("Could not verify the change. Reopen before retrying.\n{e}"),
                    )?,
                }
            }
            "DatabaseSaveAs" => {
                if let Some(db) = &mut opened
                    && let Some(dest) = gtk::file(true, c"Save encrypted copy", c"Database")?
                {
                    match db.encrypted_copy(&dest) {
                        Ok(()) => {
                            message = "Encrypted copy saved. The original database is still open."
                        }
                        Err(e) => gtk::info("Save database as", &e.to_string())?,
                    }
                }
            }
            "All" => {
                if let Some(db) = &mut opened {
                    db.group = None;
                    db.query.get_mut().zeroize();
                    db.hits.get_mut().zeroize();
                }
            }
            "Group" => {
                if let Some(db) = &mut opened
                    && let Some(i) = selected
                {
                    db.group = Some(i);
                    db.query.get_mut().zeroize();
                    db.hits.get_mut().zeroize();
                }
            }
            "Tab" => {
                if let (Some(active), Some(other)) =
                    (opened.as_mut(), selected.and_then(|i| tabs.get_mut(i)))
                {
                    clipboard::clear();
                    std::mem::swap(active, other);
                    message = "Ready";
                }
            }
            "DatabaseClose" | "LockDatabases" => {
                clipboard::clear();
                if let Some(db) = &opened {
                    db.clear_session();
                }
                opened = if action == "DatabaseClose" {
                    tabs.pop()
                } else {
                    tabs.clear();
                    None
                };
                message = if action == "DatabaseClose" {
                    "Closed."
                } else {
                    "Locked."
                };
            }
            "Toggle" | "Import KeePassX settings…" => {
                if action == "Toggle" {
                    settings.toolbar = !settings.toolbar;
                } else {
                    preferences::import(&mut settings)?;
                }
                if let Err(e) = preferences::save(&prefs, &settings) {
                    gtk::info("Cannot save preferences", &e.to_string())?;
                }
            }
            "Auto-Type test" => {
                message = if gtk::autotype()? {
                    "Test finished."
                } else {
                    "Test cancelled or unavailable."
                };
            }
            "Shortcut test" => {
                message = if gtk::shortcut()? && gtk::autotype()? {
                    "Test finished."
                } else {
                    "Test unavailable or cancelled."
                };
            }
            "Quit" => {
                window.hide();
                drop(opened);
                drop(tabs);
                clipboard::clear();
                yubikey::stop();
                return Ok(());
            }
            "About" => gtk::about()?,
            "Settings" => {
                if let Some(updated) = gtk::settings(&settings)? {
                    if updated.limits != settings.limits {
                        if let Err(e) = limits::save(&config, updated.limits) {
                            gtk::info("Cannot save file limits", &e.to_string())?;
                            continue;
                        }
                        vault::set_file_limits(updated.limits)?;
                    }
                    settings = updated;
                    gtk::configure_security(&settings);
                    if settings.lock_on_removal && !yubikey::monitor() {
                        gtk::info(
                            "USB monitoring unavailable",
                            "KeeRust could not monitor YubiKey removal. Check desktop permissions.",
                        )?;
                    }
                    if let Err(e) = preferences::save(&prefs, &settings) {
                        gtk::info("Cannot save preferences", &e.to_string())?;
                    }
                    if clipboard::remaining().is_some() {
                        clipboard::clear();
                    }
                }
            }
            _ => bail!("unhandled menu action {action}"),
        }
    }
}

#[cfg(test)]
#[test]
fn keyfile_creation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.key");
    create_keyfile(&path)?;
    let data = std::fs::read(&path)?;
    assert!(std::str::from_utf8(&data)?.contains("<Version>1.00</Version>"));
    assert_ne!(keerust::keys::file_key(&data), keerust::keys::hash(&data));
    assert!(create_keyfile(&path).is_err());
    assert_eq!(data, std::fs::read(path)?);
    Ok(())
}

#[test]
fn resave_on_open_reports_progress_and_loads_the_saved_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("legacy.rqdbx");
    let source = include_bytes!("../../tests/data/Example.kdbx");
    std::fs::write(&path, source)?;
    let mut password = vault::Locked::new()?;
    password[..6].copy_from_slice(b"sample");
    let input = encode(
        Credentials {
            pending: None,
            password: Some((password, 6)),
            keyfile: None,
            rqkey: None,
            slot: None,
        },
        "",
    )?;
    let mut updates = Vec::new();
    let catalog = worker(
        "resave-open-progress",
        &path,
        0,
        &input.bytes[..input.len],
        true,
        &mut None,
        &mut |frame| {
            let [0xfe, percent] = frame else {
                bail!("invalid progress frame")
            };
            updates.push(*percent);
            Ok(())
        },
    )?;
    assert_eq!(updates, [0, 50, 75, 100]);
    let db = decode(&path, catalog.as_bytes())?;
    assert!(db.indexed && db.current());
    assert_eq!(db.rows[0].2, "Example");
    Ok(())
}

#[test]
fn worker_rqkey_locations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("Login.rqdbx");
    let adjacent = vault::rqkey_path(&db);
    std::fs::copy("tests/data/Login.rqdbx", &db)?;
    std::fs::copy("tests/data/Login.rqkey", &adjacent)?;
    let open = |input: &[u8], gui| worker("open", &db, 0, input, gui, &mut None, &mut |_| Ok(()));
    open(b"masterpw\n", false)?;
    let moved = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"moved \xff.rqkey"));
    std::fs::rename(adjacent, &moved)?;
    assert!(open(b"masterpw\n", false).is_err());
    let cover = dir.path().join("cover.jpg");
    let texture: Vec<u8> = (0..1024_u32 * 1024)
        .scan(1_u32, |state, _| {
            *state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            Some((*state >> 24) as u8)
        })
        .collect();
    std::fs::write(
        &cover,
        jpeg::compress(
            &texture,
            1024,
            1024,
            jpeg::PixelFormat::Grayscale,
            92,
            jpeg::Subsampling::S444,
        )?,
    )?;
    let hidden = vault::rqkey_image::embed(&cover, &moved, dir.path(), "hidden.jpg")?;
    for key in [moved, hidden] {
        let mut pass = vault::Locked::new()?;
        pass[..8].copy_from_slice(b"masterpw");
        let input = encode(
            Credentials {
                password: Some((pass, 8)),
                rqkey: Some(key),
                ..Default::default()
            },
            "",
        )?;
        open(&input.bytes[..input.len], true)?;
    }
    Ok(())
}

#[test]
fn legacy_three_factors() -> Result<()> {
    use keerust::keys::{Reply, recovery};
    struct TestKey;
    impl Device for TestKey {
        fn first(&mut self) -> Result<u32> {
            Ok(123)
        }
        fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
            assert!(block);
            assert_eq!(&input[32..], &[32; 32]);
            Reply::Response(recovery(
                &[slot; 20],
                &input[..32].try_into().unwrap(),
                true,
            ))
        }
    }
    let dir = tempfile::tempdir()?;
    let keyfile = dir.path().join("example.key");
    create_keyfile(&keyfile)?;
    let key = std::fs::read(&keyfile)?;
    let password = "päss Ω";
    let db = dir.path().join("three-factors");
    let mut device = TestKey;
    vault::rekey(
        include_bytes!("../../tests/data/Compressed.kdbx"),
        &mut Factors {
            password: Some(""),
            ..Default::default()
        },
        &mut Factors {
            password: Some(password),
            file: Some(&key),
            token: Some((&mut device, 2)),
            rqkey: None,
        },
        &db,
    )?;
    let data = vault::read_database(&db)?;
    for slot in [Some(2), Some(1), None] {
        let mut pass = vault::Locked::new()?;
        pass[..password.len()].copy_from_slice(password.as_bytes());
        let message = encode(
            Credentials {
                pending: None,
                password: Some((pass, password.len())),
                keyfile: Some(keyfile.clone()),
                rqkey: None,
                slot,
            },
            "",
        )?;
        let parsed = material(&message.bytes[..message.len], true)?;
        let mut updates = Vec::new();
        let result = catalog(
            &data,
            &mut parsed.factors(&mut device),
            true,
            &mut |value| {
                updates.push(value);
                Ok(())
            },
        );
        if slot == Some(2) {
            assert_eq!(updates.first(), Some(&0));
            assert_eq!(updates.last(), Some(&100));
            assert!(updates.windows(2).all(|pair| pair[0] < pair[1]));
        } else {
            assert!(updates.is_empty());
        }
        assert_eq!(result.is_ok(), slot == Some(2));
    }
    let upgraded = dir.path().join("upgraded");
    let expected = vault::convert(
        &data,
        &mut Factors {
            password: Some(password),
            file: Some(&key),
            token: Some((&mut device, 2)),
            rqkey: None,
        },
        &upgraded,
        vault::Format::Rqdbx,
        Memory::MiB64,
    )?;
    let upgraded_data = vault::read_database(&upgraded)?;
    let mut reopened_device = TestKey;
    let key = std::fs::read(&keyfile)?;
    let mut fresh = Factors {
        password: Some(password),
        file: Some(&key),
        token: Some((&mut reopened_device, 2)),
        rqkey: Some(vault::rqkey_path(&upgraded)),
    };
    assert_eq!(vault::inspect(&upgraded_data, &mut fresh)?, expected);
    assert_eq!(vault::read_database(&db)?, data);
    fresh.token.as_mut().context("Missing test YubiKey")?.1 = 1;
    let error = vault::inspect(&upgraded_data, &mut fresh).unwrap_err();
    assert!(error.to_string().contains("RQDBX database header"));

    Ok(())
}

#[test]
fn detected_slot_two_unlocks_with_arbitrary_file() -> Result<()> {
    use keerust::keys::{Reply, recovery};
    use std::os::unix::net::UnixDatagram;
    struct Detected {
        probed: bool,
        passive: bool,
        test_key: u8,
    }
    impl Device for Detected {
        fn first(&mut self) -> Result<u32> {
            panic!("unexpected USB reacquisition")
        }
        fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
            assert_eq!(slot, 2);
            if !block {
                let first = !self.probed;
                self.probed = true;
                assert_eq!(input[1..], [63; 63]);
                if first && self.passive {
                    return Reply::Error;
                }
                return if self.passive {
                    Reply::Response([0x55; 20])
                } else {
                    Reply::Touch
                };
            }
            assert!(self.probed);
            assert_eq!(input[..32], [1; 32]);
            assert_eq!(input[32..], [32; 32]);
            Reply::Response(recovery(
                &[self.test_key; 20],
                &input[..32].try_into().unwrap(),
                true,
            ))
        }
    }
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("key data.bin");
    std::fs::write(&file, (0..=255u8).collect::<Vec<_>>().repeat(100))?;
    for (passive, test_key) in [(false, 2), (true, 2), (true, 3)] {
        let (client, server) = UnixDatagram::pair()?;
        for socket in [&client, &server] {
            socket.set_read_timeout(Some(std::time::Duration::from_secs(120)))?;
        }
        let job = std::thread::spawn(move || {
            yubikey::scan_slots(
                &server,
                Box::new(Detected {
                    probed: false,
                    passive,
                    test_key,
                }),
                42,
                &[2, 1],
            )
        });
        let mut buf = [0; 256];
        let n = client.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"slot2\n");
        let n = client.recv(&mut buf)?;
        let (choices, i) = yubikey::choices(std::str::from_utf8(&buf[..n])?)?;
        assert_eq!(choices[i].0, 2);
        assert_eq!(choices[0].1, "Slot 1 (manual)");
        assert_eq!(choices[i].1.ends_with(" - Passive"), passive);
        let mut pass = vault::Locked::new()?;
        let password = "päss Ω".as_bytes();
        pass[..password.len()].copy_from_slice(password);
        let msg = encode(
            Credentials {
                pending: None,
                password: Some((pass, password.len())),
                keyfile: Some(file.clone()),
                rqkey: None,
                slot: Some(choices[i].0),
            },
            "",
        )?;
        yubikey::send_request(
            &client,
            "open",
            Path::new("tests/data/SlotTwo.kdbx"),
            0,
            &msg.bytes[..msg.len],
        )?;
        // send_request() clears timeouts on this socket; restore one before recv.
        client.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        let mut len = [0u8; 4];
        let got = client.recv(&mut len);
        if got.is_err() {
            let _ = client.send(b"quit");
            drop(client);
            let result = job.join();
            if let Ok(result) = result {
                result?;
            }
            panic!("no yubikey response");
        }
        let n = u32::from_le_bytes(len) as usize;
        let mut body = vec![0u8; n];
        client.recv(&mut body)?;
        let _ = client.send(b"quit");
        drop(client);
        let result = job.join().unwrap();
        result?;
        if test_key == 2 {
            assert_ne!(body.first(), Some(&0xff), "unexpected error frame");
            let text = String::from_utf8(body)?;
            assert!(text.contains(&BASE64_STANDARD.encode("Slot two")));
        } else {
            assert_eq!(body.first(), Some(&0xff), "expected error frame");
            let text = String::from_utf8_lossy(&body[1..]);
            assert!(text.contains("slot 2 selected. Response received.\nPassword enabled.\nKey file 25600 bytes, SHA-256"));
            assert!(!text.contains("päss"));
            assert!(text.contains("Cannot verify the legacy database"));
        }
    }
    Ok(())
}

/// A detected token uses a locked credential buffer in the desktop process.
///
/// Commands are length-prefixed. The first payload is the credential envelope;
/// later payloads are `action\0index\0title`. Responses are length-prefixed bytes.
struct SessionWorker {
    child: Option<std::process::Child>,
    /// Already-authorized YubiKey helper; reuse it instead of asking USB again.
    pending: Option<yubikey::Pending>,
    path: PathBuf,
    /// Credential envelope for the already-open key.
    envelope: vault::Locked<65536>,
    env_len: usize,
}

impl SessionWorker {
    fn start(path: &Path, mut credentials: Credentials) -> Result<Self> {
        // Keep the detected key so open and later reads share one USB allow.
        let pending = credentials.pending.take();
        let input = encode(credentials, "")?;
        if pending.is_some() {
            let mut envelope = vault::Locked::new()?;
            let n = input.len.min(envelope.len());
            envelope[..n].copy_from_slice(&input.bytes[..n]);
            drop(input);
            return Ok(Self {
                child: None,
                pending,
                path: path.to_owned(),
                envelope,
                env_len: n,
            });
        }
        let mut child = worker_command()?
            .args(["--desktop", "session"])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            let stdin = child.stdin.as_mut().context("missing session stdin")?;
            write_frame(stdin, &input.bytes[..input.len])?;
            stdin.flush()?;
        }
        drop(input);
        let stdout = child.stdout.as_mut().context("missing session stdout")?;
        let ready = read_frame(stdout)?;
        if ready.first() == Some(&0xff) {
            let mut err = Vec::new();
            if let Some(stderr) = child.stderr.as_mut() {
                let _ = stderr.read_to_end(&mut err);
            }
            let msg = String::from_utf8_lossy(&ready[1..]);
            let detail = String::from_utf8_lossy(&err);
            bail!(
                "session worker: {}{}",
                msg.trim().trim_start_matches("Error: "),
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(" • {}", detail.trim().trim_start_matches("Error: "))
                }
            );
        }
        Ok(Self {
            child: Some(child),
            pending,
            path: path.to_owned(),
            envelope: vault::Locked::new()?,
            env_len: 0,
        })
    }

    fn call(&mut self, action: &str, index: usize, title: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.send(action, index, title)?;
        if action != "type-shared" {
            return self.receive();
        }
        loop {
            let frame = self.receive()?;
            if frame.is_empty() {
                return Ok(frame);
            }
            ensure!(
                matches!(&frame[..], [0xfd, _, _, _, _]),
                "Invalid Auto-Type frame"
            );
            let ack = [u8::from(clipboard::tap(&frame[1..]).is_ok())];
            if let Some(pending) = &self.pending {
                pending.socket.send(&ack)?;
            } else {
                self.child
                    .as_mut()
                    .and_then(|c| c.stdin.as_mut())
                    .context("Missing Auto-Type pipe")?
                    .write_all(&ack)?;
            }
        }
    }

    fn output_fd(&self) -> Result<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        if let Some(pending) = &self.pending {
            Ok(pending.socket.as_fd())
        } else {
            Ok(self
                .child
                .as_ref()
                .and_then(|c| c.stdout.as_ref())
                .context("Missing session output")?
                .as_fd())
        }
    }

    fn ready(&self) -> Result<bool> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let output = self.output_fd()?;
        let mut fds = [PollFd::new(&output, PollFlags::IN)];
        Ok(poll(&mut fds, Some(&Timespec::default()))? != 0)
    }

    fn send(&mut self, action: &str, index: usize, title: &str) -> Result<()> {
        if let Some(pending) = self.pending.as_mut() {
            let end = self.env_len + title.len();
            ensure!(end <= self.envelope.len(), "Session input too large");
            self.envelope[self.env_len..end].copy_from_slice(title.as_bytes());
            let result = pending.send(action, &self.path, index, &self.envelope[..end]);
            self.envelope[self.env_len..end].zeroize();
            return result;
        }
        let child = self.child.as_mut().context("missing session worker")?;
        let stdin = child.stdin.as_mut().context("missing session stdin")?;
        send_command(stdin, action, index, title)
    }
    fn receive(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(pending) = self.pending.as_mut() {
            return pending.receive();
        }
        let child = self.child.as_mut().context("missing session worker")?;
        let stdout = child.stdout.as_mut().context("missing session stdout")?;
        let raw = match read_frame(stdout) {
            Ok(raw) => raw,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let mut err = Vec::new();
                if let Some(stderr) = child.stderr.as_mut() {
                    let _ = stderr.read_to_end(&mut err);
                }
                let detail = String::from_utf8_lossy(&err);
                bail!(
                    "session worker: {e}{}",
                    if detail.is_empty() {
                        String::new()
                    } else {
                        format!(" • {}", detail.trim().trim_start_matches("Error: "))
                    }
                );
            }
        };
        if raw.first() == Some(&0xff) {
            let msg = String::from_utf8_lossy(&raw[1..]);
            bail!("{}", msg.trim().trim_start_matches("Error: "));
        }
        Ok(raw)
    }
}

fn send_command(out: &mut impl Write, action: &str, index: usize, title: &str) -> Result<()> {
    let header = format!("{action}\0{index}\0");
    let n = header.len() + title.len();
    ensure!(n <= 65536, "Session input too large");
    let mut payload = vault::Locked::<65536>::new()?;
    payload[..header.len()].copy_from_slice(header.as_bytes());
    payload[header.len()..n].copy_from_slice(title.as_bytes());
    write_frame(out, &payload[..n])?;
    drop(payload);
    out.flush()?;
    Ok(())
}

impl Drop for SessionWorker {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_frame(w: &mut impl Write, bytes: &[u8]) -> Result<()> {
    for all in [&u32::try_from(bytes.len())?.to_le_bytes()[..], bytes] {
        let mut off = 0;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while off < all.len() {
            match w.write(&all[off..]) {
                Ok(0) => bail!("Session pipe closed"),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        bail!("session worker: resource temporarily unavailable");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

fn read_exact_retry(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<()> {
    let mut off = 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof",
                ));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame(r: &mut impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    if let Err(e) = read_exact_retry(r, &mut len) {
        bail!(
            "{}",
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                "session worker closed before replying"
            } else {
                "session worker: failed to fill whole buffer"
            }
        );
    }
    let n = u32::from_le_bytes(len) as usize;
    ensure!(n <= 16 * 1024 * 1024, "session response too large");
    let mut buf = Zeroizing::new(vec![0; n]);
    read_exact_retry(r, &mut buf)
        .map_err(|_| anyhow::anyhow!("session worker: failed to fill whole buffer"))?;
    Ok(buf)
}

/// Worker loop that accepts framed commands after a single credential envelope.
fn session_loop(path: &Path) -> Result<()> {
    use std::os::fd::AsFd;
    let mut raw = vault::Locked::<65537>::new()?;
    // Avoid retaining factors and field values in the global stdio buffers.
    let mut stdin = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    let mut stdout = std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    let mut len = [0u8; 4];
    read_exact_retry(&mut stdin, &mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    ensure!(n < raw.len(), "session credentials too large");
    read_exact_retry(&mut stdin, &mut raw[..n])?;
    let envelope_len = n;
    // Open YubiKey once and reuse it for every command in this session.
    let mut device: Option<Box<dyn Device>> = None;
    write_frame(&mut stdout, b"ok")?;
    loop {
        let mut len = [0u8; 4];
        match read_exact_retry(&mut stdin, &mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let n = u32::from_le_bytes(len) as usize;
        ensure!(n <= 65536, "session command too large");
        let mut cmd = vault::Locked::<65536>::new()?;
        read_exact_retry(&mut stdin, &mut cmd[..n])?;
        let mut parts = cmd[..n].splitn(3, |b| *b == 0);
        let action = parts.next().context("missing action")?;
        let index: usize = std::str::from_utf8(parts.next().context("missing index")?)?.parse()?;
        let title = parts.next().unwrap_or_default();
        let action = std::str::from_utf8(action)?;
        let end = envelope_len + title.len();
        if end >= raw.len() {
            write_frame(&mut stdout, b"\xffSession input too large")?;
            continue;
        }
        raw[envelope_len..end].copy_from_slice(title);
        let outcome = worker(
            action,
            path,
            index,
            &raw[..end],
            true,
            &mut device,
            &mut |frame| {
                write_frame(&mut stdout, frame)?;
                if frame.first() == Some(&0xfd) {
                    let mut ack = [0];
                    read_exact_retry(&mut stdin, &mut ack)?;
                    ensure!(ack == [1], "Desktop session refused Auto-Type");
                }
                Ok(())
            },
        );
        raw[envelope_len..end].zeroize();
        match outcome {
            Ok(value) => {
                write_frame(&mut stdout, value.as_bytes())?;
            }
            Err(e) => {
                // Prefix 0xff so the UI can tell errors from data frames.
                let mut msg = Zeroizing::new(vec![0xff]);
                msg.extend_from_slice(format!("{e:#}").as_bytes());
                write_frame(&mut stdout, &msg)?;
            }
        }
        stdout.flush()?;
    }
}
