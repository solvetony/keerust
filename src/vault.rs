mod details;
pub use details::{Details, attachment, details, history_preview, restore_fields};
mod indexed;
pub use indexed::rqkey_image;
pub use indexed::{
    add_entry_at, edit_field_at, edit_fields_at, is_indexed, read_field_at, remove_entry_at,
    rqkey_path, sample_title_at,
};
mod locked;
pub use locked::Locked;
use locked::PlainReader;
mod login;
mod manage;
pub use manage::{Mutation, change_key, import_file, modify, modify_snapshot, repair_copy};
mod rqdbx;
mod scoped;
pub use login::{type_login, type_sample_login, type_sequence};
use scoped::{Change, Scope};
pub use scoped::{
    read_field, read_sample_title, remove_entry, search_catalog, search_entries, visit_group_field,
    visit_titles,
};
use sha2::{Digest, Sha256};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Memory {
    MiB64 = 64,
    MiB128 = 128,
    #[default]
    MiB256 = 256,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    Legacy,
    /// KDBX 4.0 (`0x00040000`).
    Kdbx40,
    /// KDBX 4.1 (`0x00040001`).
    Kdbx41,
    #[default]
    Rqdbx,
}
impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Self::Legacy => "Legacy 3.1",
            Self::Kdbx40 => "KDBX 4.0",
            Self::Kdbx41 => "KDBX 4.1",
            Self::Rqdbx => "RQDBX 1.0",
        }
    }
}
use crate::{
    keys::{Factors, Key, hash, keepassx_xml},
    stream::{Blocks, Cbc, Encoder},
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use flate2::{Compression, bufread::MultiGzDecoder, write::GzEncoder};
use quick_xml::{
    Reader, Writer,
    events::{BytesText, Event},
};
use salsa20::{
    Salsa20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};
use std::{
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};
mod limits;
pub use limits::{
    DEFAULT_LIMITS, FILE_TYPES, FileLimits, MAX_MB, file_description, gzip_rqdbx_candidate,
    read_database, set_file_limits,
};
const MAX_XML: usize = 256 * 1024 * 1024;
const MAX_ATTACHMENTS: usize = 128 * 1024 * 1024;
const LIMIT: usize = 16 * 1024 * 1024;
const CIPHERTEXT_SPOOL_LIMIT: usize = 800_000_000;
/// AES-256 cipher UUID (KDBX 2/3/4).
const AES: [u8; 16] = [
    49, 193, 242, 230, 191, 113, 67, 80, 190, 88, 5, 33, 106, 252, 90, 255,
];
/// ChaCha20 cipher UUID (KDBX 4).
const CHACHA20: [u8; 16] = [
    214, 3, 138, 43, 139, 111, 76, 181, 165, 36, 51, 154, 49, 219, 181, 154,
];
/// Twofish cipher UUID (KDBX 4).
const TWOFISH: [u8; 16] = [
    173, 104, 242, 159, 87, 111, 75, 185, 163, 106, 212, 122, 249, 101, 52, 108,
];

/// Outer payload cipher used by KDBX 2/3/4 files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OuterCipher {
    Aes,
    Twofish,
    ChaCha20,
}
impl OuterCipher {
    fn from_uuid(id: &[u8]) -> Result<Self> {
        match id {
            x if x == AES => Ok(Self::Aes),
            x if x == TWOFISH => Ok(Self::Twofish),
            x if x == CHACHA20 => Ok(Self::ChaCha20),
            _ => bail!("unsupported cipher"),
        }
    }
    fn uuid(self) -> &'static [u8; 16] {
        match self {
            Self::Aes => &AES,
            Self::Twofish => &TWOFISH,
            Self::ChaCha20 => &CHACHA20,
        }
    }
    fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20 => 12,
            Self::Aes | Self::Twofish => 16,
        }
    }
}
fn take<const N: usize>(data: &mut impl Read) -> Result<[u8; N]> {
    let mut out = [0; N];
    data.read_exact(&mut out)?;
    Ok(out)
}
enum Body<'a> {
    Slice(&'a [u8]),
    Memory(Vec<u8>),
    File(std::fs::File, u64, u64),
    FramedFile(std::fs::File, u64, u64),
}

impl Body<'_> {
    fn from_spool(ciphertext: tempfile::SpooledTempFile) -> Result<Self> {
        Ok(match ciphertext.into_inner() {
            tempfile::SpooledData::InMemory(cursor) => Self::Memory(cursor.into_inner()),
            tempfile::SpooledData::OnDisk(file) => {
                let len = file.metadata()?.len();
                Self::File(file, 0, len)
            }
        })
    }

    fn len(&self) -> u64 {
        match self {
            Self::Slice(data) => data.len() as u64,
            Self::Memory(data) => data.len() as u64,
            Self::File(_, _, len) | Self::FramedFile(_, _, len) => *len,
        }
    }

    fn reader(&self) -> Result<Box<dyn Read + '_>> {
        Ok(match self {
            Self::Slice(bytes) => Box::new(*bytes),
            Self::Memory(bytes) => Box::new(bytes.as_slice()),
            Self::File(file, offset, len) => {
                // Use positional reads so repeated or nested scans do not share a seek cursor.
                Box::new(BufReader::with_capacity(
                    64 * 1024,
                    Read::take(FileReader { file, pos: *offset }, *len),
                ))
            }
            Self::FramedFile(file, offset, _) => Box::new(BufReader::with_capacity(
                64 * 1024,
                rqdbx::CiphertextReader::new(FileReader { file, pos: *offset }),
            )),
        })
    }
}

struct FileReader<'a> {
    file: &'a std::fs::File,
    pos: u64,
}

impl Read for FileReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let n = self.file.read_at(bytes, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

struct Vault<'a> {
    indexed: Option<indexed::Store>,
    body: Body<'a>,
    modern: Option<rqdbx::Cost>,
    key: Locked<32>,
    header: Key,
    iv: Zeroizing<Vec<u8>>,
    outer: OuterCipher,
    stream: Locked<32>,
    start: Key,
    gzip: bool,
    rounds: u64,
    keepassx_xml: bool,
}
impl<'a> Vault<'a> {
    fn open(data: &'a [u8], f: &mut Factors) -> Result<Self> {
        if indexed::is_indexed(data) {
            return indexed::open(data, f);
        }
        limits::validate(data, data.len() as u64)?;
        let mut body = data;
        ensure!(
            take::<8>(&mut body)? == [3, 217, 162, 154, 103, 251, 75, 181],
            "signature"
        );
        let version = u32::from_le_bytes(take(&mut body)?);
        if matches!(version, rqdbx::VERSION_40 | rqdbx::VERSION_41) {
            return rqdbx::open(data, f);
        }
        ensure!(matches!(version >> 16, 2 | 3), "unsupported version");
        let mut fields = [None; 11];
        loop {
            let id = take::<1>(&mut body)?[0] as usize;
            let n = u16::from_le_bytes(take(&mut body)?) as usize;
            ensure!(
                id < 11 && fields[id].is_none() && n <= body.len(),
                "header field"
            );
            fields[id] = Some(&body[..n]);
            body = &body[n..];
            if id == 0 {
                break;
            }
        }
        let get = |id: usize| fields[id].ok_or_else(|| anyhow::anyhow!("missing header field"));
        let outer = OuterCipher::from_uuid(get(2)?)?;
        ensure!(get(10)? == 2u32.to_le_bytes(), "unsupported cipher");
        let gzip = u32::from_le_bytes(get(3)?.try_into()?);
        ensure!(gzip <= 1, "compression");
        let rounds = u64::from_le_bytes(get(6)?.try_into()?);
        let seed = get(5)?.try_into()?;
        let t = Locked::copy(f.transformed(seed, rounds)?)?;
        let prefix = f.legacy_prefix(get(4)?.try_into()?)?;
        let derive = |t: &Key| {
            Locked::copy(Zeroizing::new(
                prefix.clone().chain_update(t).finalize().into(),
            ))
        };
        let key = derive(&t)?;
        drop(t);
        let iv = get(7)?;
        ensure!(iv.len() == outer.iv_len(), "iv length");
        let mut db = Self {
            indexed: None,
            body: Body::Slice(body),
            modern: None,
            key,
            header: hash(&data[..data.len() - body.len()]),
            iv: Zeroizing::new(iv.to_vec()),
            outer,
            stream: Locked::copy(Zeroizing::new(get(8)?.try_into()?))?,
            start: get(9)?.try_into()?,
            gzip: gzip == 1,
            rounds,
            keepassx_xml: false,
        };
        if version == 0x30001
            && let Some(file) = f.file
            && !db.matches_start(&mut db.plaintext()?)?
            && let Some(xml) = keepassx_xml(file)
        {
            let t = Locked::copy(f.transformed_with_xml(seed, rounds, Some(&xml))?)?;
            db.key = derive(&t)?;
            db.keepassx_xml = true;
        }
        Ok(db)
    }
    fn matches_start(&self, reader: &mut dyn Read) -> Result<bool> {
        let mut check = [0; 32];
        reader.read_exact(&mut check)?;
        Ok(check == self.start)
    }
    fn plaintext(&self) -> Result<Box<dyn Read + '_>> {
        let reader = self.body.reader()?;
        let len = self.body.len();
        Ok(match self.outer {
            OuterCipher::Aes => {
                let iv: [u8; 16] = self.iv.as_slice().try_into()?;
                Box::new(Cbc::<_, aes::Aes256>::new(reader, len, &self.key, iv)?)
            }
            OuterCipher::Twofish => {
                let iv: [u8; 16] = self.iv.as_slice().try_into()?;
                Box::new(Cbc::<_, twofish::Twofish>::new(reader, len, &self.key, iv)?)
            }
            OuterCipher::ChaCha20 => {
                let iv: [u8; 12] = self.iv.as_slice().try_into()?;
                Box::new(crate::stream::Stream::chacha20(reader, &self.key, &iv)?)
            }
        })
    }
    fn reader(&self) -> Result<Box<dyn Read + '_>> {
        if let Some(store) = &self.indexed {
            return store.reader(None);
        }
        let plain = self.plaintext()?;
        if self.modern.is_some() {
            return if self.gzip {
                Ok(Box::new(MultiGzDecoder::new(PlainReader::new(plain)?)))
            } else {
                Ok(plain)
            };
        }
        let mut cbc = plain;
        ensure!(
            self.matches_start(&mut cbc)?,
            "Cannot verify the legacy database. Check the password, original key file and YubiKey slot.\nAES transform rounds used: {}.{}",
            self.rounds,
            if self.keepassx_xml {
                " KeePassX XML compatibility also checked."
            } else {
                ""
            }
        );
        let blocks = Blocks::new(cbc);
        if self.gzip {
            Ok(Box::new(MultiGzDecoder::new(PlainReader::new(blocks)?)))
        } else {
            Ok(Box::new(blocks))
        }
    }
}
fn salsa(key: &Key) -> Salsa20 {
    Salsa20::new(&hash(key).into(), &[232, 48, 9, 75, 151, 32, 93, 42].into())
}
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Info {
    pub groups: Vec<String>,
    pub name: String,
    pub history: usize,
    pub attachments: usize,
    pub attachment_hashes: Vec<Key>,
    pub icons: usize,
    pub deleted: usize,
    pub entries: usize,
    pub repaired: bool,
}
#[derive(Default)]
pub struct Entry {
    pub icon_id: usize,
    pub group: String,
    pub legacy_attachment: Option<(String, Zeroizing<Vec<u8>>)>,
    search_disabled: bool,
    fields: Vec<(String, Zeroizing<String>)>,
}
impl Entry {
    pub fn field(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map_or("", |(_, v)| v.as_str())
    }
    pub fn matches(&self, term: &str) -> bool {
        self.matches_case(term, false)
    }
    pub fn matches_case(&self, term: &str, sensitive: bool) -> bool {
        !self.search_disabled
            && term.split_whitespace().all(|word| {
                let lower = Zeroizing::new(word.to_lowercase());
                ["Title", "UserName", "URL", "Notes"].iter().any(|key| {
                    let text = self.field(key);
                    if sensitive {
                        text.contains(word)
                    } else {
                        Zeroizing::new(text.to_lowercase()).contains(lower.as_str())
                    }
                })
            })
    }
}
pub struct Edit<'a> {
    pub index: usize,
    pub field: &'a str,
    pub value: &'a str,
}
enum FieldCipher {
    Legacy(Box<Salsa20>),
    Modern {
        cpu: Box<chacha20::ChaCha20>,
        key: Option<Zeroizing<[u8; 44]>>,
    },
}
impl FieldCipher {
    fn apply(&mut self, data: &mut [u8]) -> Result<()> {
        match self {
            Self::Legacy(cipher) => cipher.apply_keystream(data),
            Self::Modern { cpu, key } => {
                let pos = cpu.current_pos::<u64>();
                if let Some(key) = key
                    && crate::gpu::apply(key, pos, data)?
                {
                    cpu.seek(pos + data.len() as u64);
                } else {
                    cpu.apply_keystream(data)
                }
            }
        }
        Ok(())
    }
}
struct Output<'a> {
    header: Option<Key>,
    legacy_source: Option<&'a Vault<'a>>,
    stream: FieldCipher,
    edit: Option<Edit<'a>>,
}
struct Inner {
    cipher: FieldCipher,
    blobs: std::collections::HashMap<Vec<u8>, (usize, Key)>,
    modern: bool,
}
impl Inner {
    fn legacy(stream: &Key) -> Self {
        Self {
            cipher: FieldCipher::Legacy(Box::new(salsa(stream))),
            blobs: Default::default(),
            modern: false,
        }
    }
}
impl Vault<'_> {
    fn scan(
        &self,
        repair: bool,
        visit: impl FnMut(&Entry) -> Result<()>,
        sink: impl Write,
        output: Option<Output>,
    ) -> Result<Info> {
        self.scan_mode(
            if repair { Mode::Repair } else { Mode::Strict },
            visit,
            sink,
            output,
        )
    }
    fn fingerprint(&self) -> Result<Zeroizing<Key>> {
        let mut digest = Sha256::new();
        self.scan_mode(
            Mode::Compare(&mut digest),
            |_| Ok(()),
            std::io::sink(),
            None,
        )?;
        Ok(Zeroizing::new(digest.finalize().into()))
    }
    fn scan_mode(
        &self,
        mode: Mode,
        visit: impl FnMut(&Entry) -> Result<()>,
        sink: impl Write,
        output: Option<Output>,
    ) -> Result<Info> {
        let mut reader = self.reader()?;
        let inner = if self.modern.is_some() {
            rqdbx::inner(&mut reader, |_, _| Ok(()))?
        } else {
            Inner::legacy(&self.stream)
        };
        scan_xml(
            reader,
            self.modern.is_none().then_some(self.header),
            inner,
            mode,
            visit,
            sink,
            output,
        )
    }
}
enum Mode<'a> {
    Details(&'a mut Details),
    Blob(&'a [u8], &'a mut Option<Zeroizing<Vec<u8>>>),
    Manage(&'a mut manage::Plan<'a>),
    Fields(Scope<'a>),
    Login(&'a mut login::Login),
    Extract(&'a mut dyn Write),
    Compare(&'a mut Sha256),
    Strict,
    Relaxed,
    Repair,
}
pub fn inspect_xml(data: &[u8], strict: bool) -> Result<Info> {
    scan_xml(
        data,
        None,
        Inner::legacy(&[0; 32]),
        if strict { Mode::Strict } else { Mode::Relaxed },
        |_| Ok(()),
        std::io::sink(),
        None,
    )
}
fn is_timestamp(tag: &str) -> bool {
    matches!(
        tag,
        "LastModificationTime"
            | "CreationTime"
            | "LastAccessTime"
            | "ExpiryTime"
            | "LocationChanged"
            | "DatabaseNameChanged"
            | "DatabaseDescriptionChanged"
            | "DefaultUserNameChanged"
            | "MasterKeyChanged"
            | "RecycleBinChanged"
            | "EntryTemplatesGroupChanged"
            | "DeletionTime"
    )
}
fn decode_attachment(text: &str) -> Result<locked::Pages> {
    let text = text.trim();
    let len = (text.len() / 4 * 3)
        .checked_sub(text.bytes().rev().take_while(|&b| b == b'=').count())
        .ok_or_else(|| anyhow::anyhow!("Invalid attachment padding"))?;
    let mut bytes = locked::Pages::scratch(len)?;
    ensure!(
        B64.decode_slice(text, &mut bytes)? == len,
        "Invalid attachment size"
    );
    Ok(bytes)
}

fn scan_xml(
    input: impl Read,
    header: Option<Key>,
    inner: Inner,
    mut mode: Mode,
    mut visit: impl FnMut(&Entry) -> Result<()>,
    sink: impl Write,
    mut output: Option<Output>,
) -> Result<Info> {
    let mut ids = Vec::<Option<[u8; 16]>>::new();
    let mut current_id = None;
    let mut binary = None;
    let mut reference = None;
    let Inner {
        mut blobs,
        mut cipher,
        modern,
    } = inner;
    let mut inline_index = 0;
    let to_modern = output.as_ref().is_some_and(|o| o.header.is_none());
    let mut skip_binaries = false;
    let mut removing = false;
    let mut removed = false;
    let mut checked = std::collections::HashSet::new();
    let mut attachment_budget = MAX_ATTACHMENTS as u64;
    let mut root_seen = false;
    let strict = !matches!(mode, Mode::Relaxed);
    let mut reader = Reader::from_reader(PlainReader::new(input.take((MAX_XML + 1) as u64))?);
    reader.config_mut().expand_empty_elements = true;
    let mut writer = Writer::new(sink);
    let mut info = Info::default();

    let mut buf = Zeroizing::new(Vec::new());
    let mut stack = Vec::<String>::new();
    let mut groups = Vec::<String>::new();
    let mut group_ids = Vec::new();
    let mut group_budget = LIMIT;
    let mut deleting_group = None;
    let mut deleting_item = None;
    let mut ordinal = 0;
    let mut disabled = Vec::new();
    let mut entry = Entry::default();
    let mut key = String::new();
    let mut value = Zeroizing::new(String::new());
    let mut field_value: Option<Zeroizing<String>> = None;
    let mut protected = false;
    let mut root = false;
    let mut root_group = false;
    let mut history = false;
    let mut header_seen = false;
    loop {
        buf.zeroize();
        if buf.capacity() > 1024 * 1024 {
            buf.shrink_to_fit();
        }
        let ev = reader.read_event_into(&mut buf)?;
        ensure!(
            reader.buffer_position() <= MAX_XML as u64,
            "XML exceeds 256 MiB"
        );
        let tag = stack.last().map_or("", String::as_str);
        match &ev {
            Event::Eof => break,
            Event::Start(e) => {
                ensure!(stack.len() < 96, "depth limit");
                let name = std::str::from_utf8(e.name().as_ref())?.to_owned();
                if stack.is_empty() {
                    ensure!(!root && name == "KeePassFile", "invalid XML root");
                    root = true;
                }
                ensure!(!protected && value.trim().is_empty(), "mixed content");
                if matches!(name.as_str(), "Group" | "Entry" | "DeletedObject") {
                    ids.push(None);
                }
                if name == "Binaries" && to_modern {
                    skip_binaries = true;
                }
                if modern && output.is_some() && !to_modern {
                    ensure!(
                        !matches!(
                            name.as_str(),
                            "QualityCheck"
                                | "PreviousParentGroup"
                                | "SettingsChanged"
                                | "MasterKeyChangeForceOnce"
                        ) && !(name == "Tags" && tag == "Group")
                            && !(name == "CustomData" && tag != "Meta"),
                        "unsupported legacy metadata"
                    );
                }
                if name == "Entry"
                    && tag == "Group"
                    && matches!(&mode,Mode::Fields(scope) if scope.remove==Some(info.entries))
                {
                    removing = true;
                }
                if let Mode::Manage(plan) = &mut mode {
                    if plan.index == info.entries && !removing {
                        let target = match (&plan.change, tag, name.as_str()) {
                            (Mutation::Detach(n), "Entry", "Binary") if !history => Some(*n),
                            (Mutation::DropVersion(n), "History", "Entry") => Some(*n),
                            (Mutation::DropAttribute(n), "Entry", "String") if !history => Some(*n),
                            _ => None,
                        };
                        if let Some(n) = target {
                            if ordinal == n {
                                removing = true;
                                deleting_item = Some(stack.len() + 1);
                                plan.done = true;
                            }
                            ordinal += 1;
                        }
                    }
                    if name == "Group"
                        && matches!(plan.change, Mutation::GroupRemove)
                        && plan.index == info.groups.len()
                    {
                        deleting_group = Some(groups.len());
                        removing = true;
                        plan.done = true;
                    }
                    if name == "Entry"
                        && tag == "Group"
                        && matches!(plan.change, Mutation::Remove)
                        && plan.index == info.entries
                    {
                        removing = true;
                        plan.done = true;
                    }
                }
                if name == "HeaderHash" {
                    ensure!(tag == "Meta", "unexpected header hash");
                }
                if name == "Binary" && tag == "Binaries" {
                    let id = e
                        .try_get_attribute("ID")?
                        .ok_or_else(|| anyhow::anyhow!("missing binary id"))?;
                    binary = Some((
                        id.value.to_vec(),
                        e.try_get_attribute("Compressed")?
                            .is_some_and(|v| v.value.eq_ignore_ascii_case(b"True")),
                    ));
                }
                let mut wrote_value = false;
                if name == "Value" && tag == "Binary" {
                    reference = e.try_get_attribute("Ref")?.map(|a| a.value.to_vec());
                    if to_modern && !modern && !removing {
                        // KeePassX emits attachments in hash order. Modern references use their position.
                        let index = if let Some(id) = &reference {
                            blobs
                                .get(id)
                                .ok_or_else(|| anyhow::anyhow!("missing attachment"))?
                                .0
                        } else {
                            let index = blobs.len() + inline_index;
                            inline_index += 1;
                            index
                        };
                        let mut mapped = quick_xml::events::BytesStart::new("Value");
                        mapped.push_attribute(("Ref", index.to_string().as_str()));
                        if reference.is_some() {
                            for attr in e.attributes() {
                                let attr = attr?;
                                if attr.key.as_ref() != b"Ref" {
                                    mapped.push_attribute(attr);
                                }
                            }
                        }
                        writer.write_event(Event::Start(mapped))?;
                        wrote_value = true;
                    }
                }
                match name.as_str() {
                    "Root" => {
                        ensure!(tag == "KeePassFile" && !root_seen, "bad root");
                        root_seen = true;
                    }
                    "Group" => {
                        if tag == "Root" {
                            ensure!(!root_group, "duplicate group");
                            root_group = true;
                        } else {
                            ensure!(tag == "Group", "group context");
                        }
                        group_ids.push(info.groups.len());
                        info.groups.push(String::new());
                        groups.push(String::new());
                        disabled.push(false);
                        if let Mode::Login(login) = &mut mode {
                            login.enter_group(info.entries);
                        }
                    }
                    "String" => {
                        key.clear();
                        field_value = None;
                    }
                    "History" => {
                        ensure!(tag == "Entry" && !history, "history context");
                        history = true;
                    }
                    "Entry" => {
                        if history {
                            ensure!(tag == "History", "history entry");
                            if !removing {
                                info.history += 1;
                                if let Mode::Details(d) = &mut mode
                                    && d.index == info.entries
                                {
                                    d.versions += 1;
                                    d.version_times.push(String::new());
                                }
                            }
                        } else {
                            ensure!(tag == "Group", "entry context");
                            entry = Entry {
                                group: groups.join("/"),
                                search_disabled: disabled.contains(&true),
                                ..Default::default()
                            };
                        }
                    }
                    "Binary" if tag == "Entry" && !removing => info.attachments += 1,
                    "Icon" if tag == "CustomIcons" => info.icons += 1,
                    "DeletedObject" => info.deleted += 1,
                    _ => {}
                }
                protected = e
                    .try_get_attribute("Protected")?
                    .is_some_and(|a| a.value.as_ref() == b"True");
                stack.push(name);
                value.zeroize();
                if !removing
                    && !skip_binaries
                    && !stack.last().is_some_and(|tag| tag == "HeaderHash")
                    && !wrote_value
                {
                    writer.write_event(ev.borrow())?;
                }
                if stack.len() == 2
                    && stack[1] == "Meta"
                    && let Some(o) = &output
                    && let Some(header) = o.header
                {
                    writer.get_mut().write_all(
                        format!("<HeaderHash>{}</HeaderHash>", B64.encode(header)).as_bytes(),
                    )?;
                    if let Some(source) = o.legacy_source {
                        writer.get_mut().write_all(b"<Binaries>")?;
                        rqdbx::inner(&mut source.reader()?, |i, bytes| {
                            let text = Zeroizing::new(B64.encode(bytes));
                            write!(
                                writer.get_mut(),
                                "<Binary ID=\"{i}\">{}</Binary>",
                                text.as_str()
                            )?;
                            Ok(())
                        })?;
                        writer.get_mut().write_all(b"</Binaries>")?;
                    }
                }
            }
            Event::Text(t) => {
                let decoded = t.decode()?;
                ensure!(
                    !stack.is_empty() || decoded.trim().is_empty(),
                    "text outside root"
                );
                for c in decoded.chars() {
                    if c < ' ' && !matches!(c, '\t' | '\r' | '\n') {
                        ensure!(matches!(mode, Mode::Repair), "invalid control character");
                        info.repaired = true;
                    } else {
                        value.push(c);
                    }
                }
            }
            Event::GeneralRef(r) => {
                let s = format!("&{};", r.decode()?);
                value.push_str(&quick_xml::escape::unescape(&s)?);
            }
            Event::End(_) => {
                let parent = stack.iter().rev().nth(1).map_or("", String::as_str);
                let mut keep = !matches!(mode, Mode::Compare(_) | Mode::Extract(_))
                    && !(matches!(mode, Mode::Strict) && output.is_some());
                let mut rewrapped = false;
                if let Mode::Fields(scope) = &mode {
                    let field = tag == "Value"
                        && parent == "String"
                        && stack.iter().rev().nth(2).is_some_and(|s| s == "Entry");
                    ensure!(!protected || field, "unsupported protected element");
                    if parent == "String" && tag == "Value" {
                        ensure!(field && !key.is_empty(), "invalid entry field");
                    }
                    if field {
                        let selected = !history
                            && scope.selected(info.entries)
                            && scope.group.is_none_or(|path| groups.join("/") == path);
                        keep = selected && scope.fields.contains(&key.as_str());
                        let expected = scope
                            .expected
                            .iter()
                            .enumerate()
                            .find(|(_, (name, _))| selected && *name == key);
                        let editing = !history
                            && output
                                .as_ref()
                                .and_then(|o| o.edit.as_ref())
                                .is_some_and(|e| e.index == info.entries && e.field == key);
                        if let Some((i, (_, text))) = expected {
                            ensure!(checked.insert(i), "duplicate field");
                            if protected {
                                let mut check = Zeroizing::new(text.as_bytes().to_vec());
                                cipher.apply(&mut check)?;
                                ensure!(*check == B64.decode(value.trim())?, "field mismatch");
                            } else {
                                ensure!(value.as_str() == *text, "field mismatch");
                            }
                        } else if protected {
                            let mut bytes = Zeroizing::new(B64.decode(value.trim())?);
                            if let Some(o) = &mut output
                                && !editing
                                && !removing
                            {
                                cipher.rewrap(&mut o.stream, &mut bytes)?;
                                value.zeroize();
                                value.push_str(&B64.encode(&bytes));
                                rewrapped = true;
                            } else if keep {
                                cipher.apply(&mut bytes)?;
                                value.zeroize();
                                value.push_str(std::str::from_utf8(&bytes)?);
                            } else {
                                cipher.skip(bytes.len())?;
                            }
                        }
                    }
                } else if let Mode::Login(login) = &mut mode {
                    let selected = !history && login.selected(info.entries);
                    let is_field = parent == "String"
                        && tag == "Value"
                        && stack.iter().rev().nth(2).is_some_and(|s| s == "Entry");
                    if parent == "Group" && tag == "EnableAutoType" {
                        login.group_setting(&value)?;
                    }
                    if tag == "Group" {
                        login.leave_group(info.entries)?;
                    }
                    if selected && parent == "AutoType" && tag == "Enabled" {
                        ensure!(value.eq_ignore_ascii_case("true"), "Auto-Type disabled");
                    }
                    ensure!(
                        !protected || (parent == "String" && tag == "Value"),
                        "unsupported protected element"
                    );
                    if is_field || protected {
                        login.record(
                            (selected && is_field).then_some(key.as_str()),
                            &value,
                            protected,
                        )?;
                        value.zeroize();
                    }
                } else if matches!(mode, Mode::Details(_) | Mode::Blob(..)) {
                    keep = false;
                    let read = matches!(&mode, Mode::Details(d)
                        if d.index == info.entries && parent == "String" && tag == "Value"
                        && !(d.preview && (key.eq_ignore_ascii_case("Password") || key.eq_ignore_ascii_case("OpenPGP Private Key")))
                        && ((!history && d.preview) || (history && d.version.is_some_and(|v| v.checked_add(1) == Some(d.versions)))));
                    if protected {
                        let mut bytes = Zeroizing::new(B64.decode(value.trim())?);
                        value.zeroize();
                        if read {
                            cipher.apply(&mut bytes)?;
                            value.push_str(std::str::from_utf8(&bytes)?);
                        } else {
                            cipher.skip(bytes.len())?;
                        }
                    }
                    if let Mode::Details(d) = &mut mode
                        && d.index == info.entries
                    {
                        match (parent, tag) {
                            ("Times", "LastModificationTime") if history && !value.is_empty() => {
                                if let Some(stamp) = d.version_times.last_mut() {
                                    *stamp = if modern {
                                        rqdbx::time_value(&value, false).unwrap_or_default()
                                    } else if value.len() <= 35
                                        && !value.chars().any(char::is_control)
                                    {
                                        value.to_string()
                                    } else {
                                        String::new()
                                    };
                                }
                            }
                            ("Entry", "IconID") if !history => {
                                d.icon = value.parse().unwrap_or_default()
                            }
                            ("String", "Key") if !history => d.attributes.push(value.to_string()),
                            ("String", "Value") if read => {
                                ensure!(!key.is_empty(), "Unsupported history field order");
                                let fields = if history {
                                    &mut d.fields
                                } else {
                                    &mut d.current
                                };
                                fields.push((std::mem::take(&mut key), value.clone()));
                            }
                            ("Binary", "Key") if !history => d.attachments.push(value.to_string()),
                            ("Binary", "Value")
                                if !history
                                    && d.attachment.is_some()
                                    && d.attachment == d.attachments.len().checked_sub(1) =>
                            {
                                if let Some(id) = &reference {
                                    d.reference = Some(id.clone())
                                } else {
                                    d.bytes = Some(Zeroizing::new(B64.decode(value.trim())?));
                                }
                            }
                            _ => {}
                        }
                    }
                } else if protected {
                    let mut raw = Zeroizing::new(B64.decode(value.trim())?);
                    value.zeroize();
                    if matches!(mode, Mode::Strict)
                        && parent == "String"
                        && tag == "Value"
                        && let Some(o) = &mut output
                        && o.edit.is_none()
                    {
                        cipher.rewrap(&mut o.stream, &mut raw)?;
                        B64.encode_string(&*raw, &mut value);
                        rewrapped = true;
                    } else {
                        cipher.apply(&mut raw)?;
                        value.push_str(std::str::from_utf8(&raw)?);
                    }
                }
                if matches!(tag, "Group" | "Entry" | "DeletedObject") {
                    let id = ids.pop().ok_or_else(|| anyhow::anyhow!("missing record"))?;
                    ensure!(!strict || id.is_some(), "missing UUID");
                    if tag == "Entry" && history {
                        ensure!(!strict || id == current_id, "history UUID mismatch");
                    }
                }
                if let Mode::Manage(plan) = &mut mode {
                    if removing
                        && matches!(plan.change, Mutation::DropAttribute(_))
                        && parent == "String"
                        && tag == "Key"
                    {
                        ensure!(
                            !matches!(
                                value.as_str(),
                                "Title" | "Password" | "UserName" | "URL" | "Notes"
                            ),
                            "Cannot remove standard field"
                        );
                    }
                    if !removing
                        && plan.index == info.entries
                        && !plan.done
                        && let Some(o) = &mut output
                    {
                        if matches!(plan.change, Mutation::Snapshot)
                            && ((tag == "History" && parent == "Entry")
                                || (tag == "Entry" && parent == "Group"))
                        {
                            let out = writer.get_mut();
                            if tag == "Entry" {
                                out.write_all(b"<History>")?;
                            }
                            write!(
                                out,
                                "<Entry><UUID>{}</UUID><IconID>{}</IconID>",
                                B64.encode(
                                    current_id
                                        .ok_or_else(|| anyhow::anyhow!("Missing entry UUID"))?
                                ),
                                entry.icon_id
                            )?;
                            for (k, v) in &entry.fields {
                                manage::field(out, &mut o.stream, k, v)?;
                            }
                            out.write_all(b"</Entry>")?;
                            if tag == "Entry" {
                                out.write_all(b"</History>")?;
                            }
                            plan.done = true;
                        }
                        if tag == "Entry" && parent == "Group" {
                            match &plan.change {
                                Mutation::Attach(name, bytes) => {
                                    let out = writer.get_mut();
                                    write!(
                                        out,
                                        "<Binary><Key>{}</Key>",
                                        quick_xml::escape::escape(*name)
                                    )?;
                                    if modern {
                                        write!(out, r#"<Value Ref="{}"/>"#, blobs.len())?;
                                    } else {
                                        let text = Zeroizing::new(B64.encode(bytes));
                                        write!(out, "<Value>{}</Value>", text.as_str())?;
                                    }
                                    out.write_all(b"</Binary>")?;
                                    plan.done = true;
                                }
                                Mutation::Icon(id) => {
                                    write!(writer.get_mut(), "<IconID>{id}</IconID>")?;
                                    plan.done = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    match (&plan.change, parent, tag) {
                        (Mutation::GroupRename(name), "Group", "Name")
                            if group_ids.last() == Some(&plan.index) =>
                        {
                            *value = (*name).to_owned();
                            plan.done = true;
                        }
                        (Mutation::Icon(id), "Entry", "IconID")
                            if !history && plan.index == info.entries =>
                        {
                            *value = id.to_string();
                            plan.done = true;
                        }
                        (Mutation::Rename(name), "Meta", "DatabaseName") => {
                            *value = (*name).to_owned();
                            plan.done = true;
                        }
                        (Mutation::Edit(changes), "String", "Value")
                            if !history && plan.index == info.entries =>
                        {
                            ensure!(!key.is_empty(), "Cannot edit reversed field order");
                            if let Some(&(name, replacement)) =
                                changes.iter().find(|(name, _)| *name == key)
                            {
                                ensure!(!plan.seen.iter().any(|s| s == name), "duplicate field");
                                plan.seen.push(name.to_owned());
                                value.zeroize();
                                value.push_str(replacement);
                            }
                        }
                        _ => {}
                    }
                    if !removing && let Some(o) = &mut output {
                        if tag == "Meta"
                            && !plan.done
                            && let Mutation::Rename(name) = &plan.change
                        {
                            write!(
                                writer.get_mut(),
                                "<DatabaseName>{}</DatabaseName>",
                                quick_xml::escape::escape(*name)
                            )?;
                            plan.done = true;
                        }
                        if tag == "Group" {
                            plan.group_end(
                                *group_ids
                                    .last()
                                    .ok_or_else(|| anyhow::anyhow!("missing group"))?,
                                writer.get_mut(),
                                &mut o.stream,
                            )?;
                        }
                        if tag == "Entry" && parent == "Group" {
                            plan.entry_end(info.entries, &entry, writer.get_mut(), &mut o.stream)?;
                        }
                    }
                }
                match (parent, tag) {
                    ("Entry", "IconID") if !history => {
                        entry.icon_id = value.trim().parse().unwrap_or_default()
                    }
                    ("Group" | "Entry" | "DeletedObject", "UUID") => {
                        let id = B64.decode(value.trim())?.try_into().ok();
                        *ids.last_mut()
                            .ok_or_else(|| anyhow::anyhow!("invalid UUID context"))? = id;
                        if parent == "Entry" && !history {
                            current_id = id;
                        }
                    }
                    ("Binaries", "Binary") => {
                        let (id, compressed) =
                            binary.take().ok_or_else(|| anyhow::anyhow!("binary id"))?;
                        let raw = decode_attachment(&value)?;
                        if let Mode::Blob(wanted, result) = &mut mode
                            && *wanted == id
                        {
                            let mut bytes = Zeroizing::new(Vec::new());
                            if compressed {
                                MultiGzDecoder::new(&raw[..])
                                    .take(attachment_budget + 1)
                                    .read_to_end(&mut bytes)?;
                            } else {
                                bytes.extend_from_slice(&raw);
                            }
                            ensure!(bytes.len() as u64 <= attachment_budget, "Attachment limit");
                            **result = Some(bytes);
                        }
                        if to_modern || matches!(mode, Mode::Extract(_)) {
                            ensure!(
                                !id.is_empty() && id.iter().all(u8::is_ascii_digit),
                                "invalid attachment ID"
                            );
                        }
                        let digest = if compressed {
                            let mut h = Sha256::new();
                            let size = {
                                let mut decoder =
                                    MultiGzDecoder::new(&raw[..]).take(attachment_budget + 1);
                                let mut scratch = locked::Pages::scratch(8192)?;
                                let mut total = 0;
                                loop {
                                    let n = decoder.read(&mut scratch)?;
                                    if n == 0 {
                                        break total;
                                    }
                                    h.update(&scratch[..n]);
                                    scratch[..n].zeroize();
                                    total += n as u64;
                                }
                            };
                            ensure!(size <= attachment_budget, "attachment size");
                            attachment_budget -= size;
                            if let Mode::Extract(w) = &mut mode {
                                let mut decoded = locked::Pages::scratch(size as usize)?;
                                MultiGzDecoder::new(&raw[..]).read_exact(&mut decoded)?;
                                rqdbx::attachment(*w, &decoded)?;
                            }
                            h.finalize().into()
                        } else {
                            if let Mode::Extract(w) = &mut mode {
                                rqdbx::attachment(*w, &raw)?;
                            }
                            attachment_budget = attachment_budget
                                .checked_sub(raw.len() as u64)
                                .ok_or_else(|| anyhow::anyhow!("Attachments exceed 128 MiB"))?;
                            hash(&raw)
                        };
                        ensure!(
                            blobs.insert(id, (blobs.len(), digest)).is_none(),
                            "duplicate attachment"
                        );
                    }
                    ("Binary", "Value") => {
                        let digest = if let Some(id) = reference.take() {
                            blobs
                                .get(&id)
                                .ok_or_else(|| anyhow::anyhow!("missing attachment"))?
                                .1
                        } else {
                            let raw = decode_attachment(&value)?;
                            ensure!(!modern, "unsupported inline attachment");
                            if let Mode::Extract(w) = &mut mode {
                                rqdbx::attachment(*w, &raw)?;
                            }
                            if to_modern {
                                value.zeroize();
                            }
                            attachment_budget = attachment_budget
                                .checked_sub(raw.len() as u64)
                                .ok_or_else(|| anyhow::anyhow!("Attachments exceed 128 MiB"))?;
                            hash(&raw)
                        };
                        if !removing {
                            info.attachment_hashes.push(digest);
                        }
                    }
                    ("Meta", "HeaderHash") => {
                        ensure!(
                            !header_seen
                                && Some(B64.decode(value.trim())?.as_slice().try_into()?) == header,
                            "header digest"
                        );
                        header_seen = true;
                        value.zeroize();
                    }
                    ("Meta", "DatabaseName") => info.name = value.to_string(),
                    ("Group", "EnableSearching") => {
                        *disabled
                            .last_mut()
                            .ok_or_else(|| anyhow::anyhow!("missing group settings"))? =
                            value.eq_ignore_ascii_case("false")
                    }
                    ("Group", "Name") => {
                        *groups
                            .last_mut()
                            .ok_or_else(|| anyhow::anyhow!("missing group name context"))? =
                            value.to_string();
                        let path = groups.join("/");
                        group_budget = group_budget
                            .checked_sub(path.len())
                            .ok_or_else(|| anyhow::anyhow!("group path limit"))?;
                        info.groups[*group_ids
                            .last()
                            .ok_or_else(|| anyhow::anyhow!("missing group"))?] = path;
                    }
                    (_, "Group") => {
                        group_ids.pop();
                        groups.pop();
                        disabled.pop();
                    }
                    (_, "History") => history = false,
                    ("String", "Key") => {
                        key = value.to_string();
                        // Reverse XML order: Value arrived before Key.
                        if let Some(text) = field_value.take() {
                            if !keep || matches!(mode, Mode::Login(_)) {
                                key.clear();
                            } else {
                                entry.fields.push((std::mem::take(&mut key), text));
                            }
                        }
                    }
                    ("String", "Value") if !history => {
                        if let Some(o) = &mut output
                            && let Some(edit) = &o.edit
                            && edit.index == info.entries
                            && edit.field == key
                        {
                            value.zeroize();
                            value.push_str(edit.value);
                            o.edit = None;
                        }
                        if !keep {
                            key.clear();
                        } else if key.is_empty() {
                            // Reverse XML order: pair later when Key arrives.
                            field_value = Some(value.clone());
                        } else if matches!(mode, Mode::Login(_)) {
                            key.clear();
                        } else {
                            entry.fields.push((std::mem::take(&mut key), value.clone()));
                        }
                    }
                    ("Group", "Entry") => {
                        if matches!(mode, Mode::Fields(_))
                            && let Some(o) = &mut output
                            && o.header.is_none()
                            && let Some(edit) = &o.edit
                            && edit.index == info.entries
                            && matches!(
                                edit.field,
                                "Title" | "UserName" | "Password" | "URL" | "Notes"
                            )
                        {
                            manage::field(writer.get_mut(), &mut o.stream, edit.field, edit.value)?;
                            o.edit = None;
                        }
                        visit(&entry)?;
                        entry = Entry::default();
                        info.entries += 1;
                    }
                    _ => {}
                }
                if let Mode::Compare(digest) = &mut mode
                    && !matches!(tag, "Binaries" | "HeaderHash")
                    && parent != "Binaries"
                    && !(parent == "Binary" && tag == "Value")
                {
                    digest.update([stack.len() as u8, u8::from(protected)]);
                    digest.update((tag.len() as u64).to_le_bytes());
                    digest.update(tag.as_bytes());
                    if !value.is_empty() && is_timestamp(tag) && !modern {
                        *value = rqdbx::time_value(&value, true)?;
                    }
                    let text = if value.trim().is_empty()
                        && matches!(
                            tag,
                            "KeePassFile"
                                | "Meta"
                                | "Root"
                                | "Group"
                                | "Entry"
                                | "History"
                                | "Binary"
                                | "String"
                                | "Times"
                                | "DeletedObjects"
                                | "DeletedObject"
                        ) {
                        ""
                    } else {
                        value.as_str()
                    };
                    digest.update((text.len() as u64).to_le_bytes());
                    digest.update(text.as_bytes());
                }
                if let Some(o) = &mut output
                    && !removing
                    && !skip_binaries
                {
                    if modern != to_modern && !value.is_empty() && is_timestamp(tag) {
                        *value = rqdbx::time_value(&value, to_modern)?;
                    }
                    if protected && !rewrapped {
                        let mut raw = Zeroizing::new(value.as_bytes().to_vec());
                        o.stream.apply(&mut raw)?;
                        value.zeroize();
                        value.push_str(&B64.encode(&raw));
                    }
                    if !value.is_empty() {
                        writer.write_event(Event::Text(BytesText::new(&value)))?;
                    }
                }
                if !removing && !skip_binaries && tag != "HeaderHash" {
                    writer.write_event(ev.borrow())?;
                }
                if deleting_item == Some(stack.len()) {
                    removing = false;
                    deleting_item = None;
                }
                if tag == "Group" && deleting_group == Some(groups.len()) {
                    removing = false;
                    deleting_group = None;
                }
                if deleting_group.is_none() && removing && tag == "Entry" && parent == "Group" {
                    removing = false;
                    removed = true;
                }
                if tag == "Binaries" {
                    skip_binaries = false;
                }
                protected = false;
                stack.pop();
                value.zeroize();
                if value.capacity() > 1024 * 1024 {
                    value.shrink_to_fit();
                }
            }
            Event::Decl(_) | Event::Comment(_) => {
                if !removing {
                    writer.write_event(ev.borrow())?
                }
            }
            _ => bail!("unsupported XML event"),
        }
        if value.len() > 1024 * 1024 {
            let mut path = stack.iter().rev().map(String::as_str);
            ensure!(
                matches!(
                    (path.next(), path.next()),
                    (Some("Binary"), Some("Binaries")) | (Some("Value"), Some("Binary"))
                ),
                "field limit"
            );
            ensure!(
                value.len() <= MAX_ATTACHMENTS.div_ceil(3) * 4,
                "Attachment limit"
            );
        }
    }
    ensure!(root && root_group && stack.is_empty(), "incomplete XML");
    ensure!(output.is_none_or(|o| o.edit.is_none()), "field missing");
    if let Mode::Fields(scope) = &mode {
        ensure!(checked.len() == scope.expected.len(), "missing field");
        ensure!(scope.remove.is_none() || removed, "entry missing");
        if removed {
            info.entries -= 1;
        }
    }
    if let Mode::Manage(plan) = &mode {
        ensure!(plan.done, "Record not found");
    }
    if let Mode::Login(login) = mode {
        login.cipher = Some(cipher);
    }
    Ok(info)
}
pub fn inspect(data: &[u8], f: &mut Factors) -> Result<Info> {
    let db = Vault::open(data, f)?;
    if db.modern.is_some() {
        db.scoped(Scope::default(), |_, _| Ok(()))
    } else {
        db.scan(false, |_| Ok(()), std::io::sink(), None)
    }
}
pub fn entry_summary(data: &[u8], f: &mut Factors, index: usize) -> Result<Zeroizing<String>> {
    let db = Vault::open(data, f)?;
    let fields = ["Title", "UserName", "URL", "Notes"];
    let scope = Scope {
        fields: &fields,
        index: Some(if db.indexed.is_some() { 0 } else { index }),
        ..Default::default()
    };
    let mut result = Zeroizing::new(String::new());
    let mut collect = |e: &Entry| {
        for (i, field) in fields.iter().enumerate() {
            let value = e.field(field);
            ensure!(!value.contains('\0'), "Invalid entry text");
            if i > 0 {
                result.push('\0');
            }
            result.push_str(value);
        }
        Ok(())
    };
    if let Some(store) = &db.indexed {
        store.selected_fields(index, scope, collect)?;
    } else {
        db.scoped(scope, |_, e| collect(e))?;
    }
    Ok(result)
}

pub fn visit_catalog(
    data: &[u8],
    f: &mut Factors,
    mut visit: impl FnMut(usize, &str, &str, usize) -> Result<()>,
) -> Result<Info> {
    visit_catalog_with_progress(data, f, |i, _, group, title, icon| {
        visit(i, group, title, icon)
    })
}

pub fn visit_catalog_with_progress(
    data: &[u8],
    f: &mut Factors,
    mut visit: impl FnMut(usize, usize, &str, &str, usize) -> Result<()>,
) -> Result<Info> {
    let db = Vault::open(data, f)?;
    let emit = |total| move |i, e: &Entry| visit(i, total, &e.group, e.field("Title"), e.icon_id);
    if db.modern.is_some() {
        let titles = || Scope {
            fields: &["Title"],
            ..Default::default()
        };
        let info = db.scoped(titles(), |_, _| Ok(()))?;
        db.scoped(titles(), emit(info.entries))
    } else {
        let info = db.scan(false, |_| Ok(()), std::io::sink(), None)?;
        let mut emit = emit(info.entries);
        let mut i = 0;
        db.scan(
            false,
            |e| {
                emit(i, e)?;
                i += 1;
                Ok(())
            },
            std::io::sink(),
            None,
        )
    }
}

pub fn visit(
    data: &[u8],
    f: &mut Factors,
    callback: impl FnMut(&Entry) -> Result<()>,
) -> Result<()> {
    let db = Vault::open(data, f)?;
    db.scan(false, |_| Ok(()), std::io::sink(), None)?;
    db.scan(false, callback, std::io::sink(), None)?;
    Ok(())
}
fn writer_lock(path: &Path) -> Result<std::fs::File> {
    // A directory lock survives atomic replacement without creating a portal sidecar.
    let directory = std::fs::File::open(parent(path))?;
    directory.lock()?;
    Ok(directory)
}

fn publish(
    tmp: tempfile::NamedTempFile,
    path: &Path,
    source: &[u8],
    allow_new: bool,
) -> Result<()> {
    let directory = writer_lock(path)?;
    if allow_new && !path.try_exists()? {
        tmp.persist_noclobber(path)?;
    } else {
        ensure!(
            limits::matches_snapshot(path, source)?,
            "Database changed. Reopen it first."
        );
        tmp.persist(path)?;
    }
    directory.sync_all()?;
    Ok(())
}

#[test]
fn competing_writers_preserve_first_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault");
    std::fs::write(&path, b"old")?;
    let results = std::thread::scope(|scope| {
        let save = || -> Result<()> {
            let mut file = temporary(&path)?;
            file.write_all(b"new")?;
            publish(file, &path, b"old", false)
        };
        let other = scope.spawn(save);
        (save(), other.join().expect("writer panicked"))
    });
    assert_ne!(results.0.is_ok(), results.1.is_ok());
    assert_eq!(std::fs::read(path)?, b"new");
    Ok(())
}

fn temporary(path: &Path) -> Result<tempfile::NamedTempFile> {
    Ok(tempfile::NamedTempFile::new_in(parent(path))?)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Only scratch ciphertext is spooled; the final database is verified on disk before replacement.
fn ciphertext_spool(path: &Path) -> tempfile::SpooledTempFile {
    tempfile::spooled_tempfile_in(CIPHERTEXT_SPOOL_LIMIT, parent(path))
}

#[test]
fn scratch_ciphertext_spills_at_limit() -> Result<()> {
    const TEST_LIMIT: usize = 64;
    let dir = tempfile::tempdir()?;
    let bytes = [0x5a; TEST_LIMIT];
    for spill in [false, true] {
        let mut spool = tempfile::spooled_tempfile_in(TEST_LIMIT, dir.path());
        spool.write_all(&bytes)?;
        if spill {
            spool.write_all(b"!")?;
        }
        let body = Body::from_spool(spool)?;
        assert_eq!(matches!(body, Body::File(..)), spill);
        assert_eq!(body.len(), (bytes.len() + usize::from(spill)) as u64);
        for _ in 0..2 {
            let mut actual = Vec::new();
            body.reader()?.read_to_end(&mut actual)?;
            assert_eq!(&actual[..bytes.len()], bytes);
            assert_eq!(
                &actual[bytes.len()..],
                if spill { b"!".as_slice() } else { &[] }
            );
        }
    }
    Ok(())
}

pub fn rewrite(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    repair: bool,
    edit: Option<Edit>,
) -> Result<Info> {
    if is_indexed(data)
        && let Some(edit) = edit
    {
        ensure!(!repair, "legacy repair only");
        return indexed::change_copy(data, f, path, Change::Edit(edit));
    }
    let db = Vault::open(data, f)?;
    rewrite_to(db, f, path, repair, edit, data)
}
pub fn rekey(data: &[u8], old: &mut Factors, new: &mut Factors, path: &Path) -> Result<Info> {
    if is_indexed(data) {
        new.rqkey.clone_from(&old.rqkey);
    }
    // Rekey can target an existing copy distinct from the source.
    let destination = if path.try_exists()? {
        Some(read_database(path)?)
    } else {
        None
    };
    let db = Vault::open(data, old)?;
    rewrite_to(
        db,
        new,
        path,
        false,
        None,
        destination.as_deref().unwrap_or_default(),
    )
}
fn rewrite_to(
    db: Vault,
    f: &mut Factors,
    path: &Path,
    repair: bool,
    edit: Option<Edit>,
    source: &[u8],
) -> Result<Info> {
    let (info, tmp) = if let Some(cost) = db.modern {
        ensure!(!repair, "legacy repair only");
        if db.indexed.is_none() {
            return indexed::create(
                Some(&db),
                f,
                path,
                edit.map(Change::Edit),
                path.try_exists()?.then_some(source),
                &mut |_| Ok(()),
            );
        }
        rqdbx::stage(Some(&db), f, path, cost, edit.map(Change::Edit))?
    } else {
        stage(db, f, path, repair, edit)?
    };
    publish(tmp, path, source, true)?;
    Ok(info)
}
fn stage(
    db: Vault,
    f: &mut Factors,
    path: &Path,
    repair: bool,
    edit: Option<Edit>,
) -> Result<(Info, tempfile::NamedTempFile)> {
    let info = db.scan(repair, |_| Ok(()), std::io::sink(), None)?;
    ensure!(info.repaired == repair, "no repair needed");
    let master: Key = rand::random();
    let seed: Key = rand::random();
    let iv: [u8; 16] = rand::random();
    let stream = Locked::<32>::random()?;
    let start: Key = rand::random();
    let xml = f.file.filter(|_| db.keepassx_xml).and_then(keepassx_xml);
    let t = Locked::copy(f.transformed_with_xml(
        &seed,
        db.rounds,
        xml.as_ref().map(|x| x.as_slice()),
    )?)?;
    let key = Locked::copy(f.final_key(&master, &t)?)?;
    drop(t);
    let mut header = vec![3, 217, 162, 154, 103, 251, 75, 181];
    header.extend(0x30001u32.to_le_bytes());
    let mut field = |id: u8, value: &[u8]| {
        header.push(id);
        header.extend((value.len() as u16).to_le_bytes());
        header.extend(value);
    };
    field(2, &AES);
    field(3, &1u32.to_le_bytes());
    field(4, &master);
    field(5, &seed);
    field(6, &db.rounds.to_le_bytes());
    field(7, &iv);
    field(8, &*stream);
    field(9, &start);
    field(10, &2u32.to_le_bytes());
    field(0, b"\r\n\r\n");
    let mut tmp = temporary(path)?;
    tmp.write_all(&header)?;
    let encoder = Encoder::new(
        BufWriter::with_capacity(64 * 1024, &mut tmp),
        &key,
        iv,
        Some(&start),
    )?;
    let mut gz = GzEncoder::new(encoder, Compression::default());
    db.scan(
        repair,
        |_| Ok(()),
        &mut gz,
        Some(Output {
            header: Some(hash(&header)),
            legacy_source: db.modern.is_some().then_some(&db),
            stream: FieldCipher::Legacy(Box::new(salsa(&stream))),
            edit,
        }),
    )?;
    gz.finish()?.finish()?;
    tmp.as_file().sync_all()?;
    limits::validate(&header, tmp.as_file().metadata()?.len())?;
    let len = tmp.as_file().metadata()?.len() - header.len() as u64;
    let check = Vault {
        indexed: None,
        body: Body::File(tmp.reopen()?, header.len() as u64, len),
        modern: None,
        key,
        header: hash(&header),
        iv: Zeroizing::new(iv.to_vec()),
        outer: OuterCipher::Aes,
        stream,
        start,
        gzip: true,
        rounds: db.rounds,
        keepassx_xml: db.keepassx_xml,
    };
    ensure!(
        check.scan(false, |_| Ok(()), std::io::sink(), None)?
            == Info {
                repaired: false,
                ..info.clone()
            },
        "round trip mismatch"
    );
    Ok((info, tmp))
}
pub fn export_csv(data: &[u8], f: &mut Factors, path: &Path) -> Result<()> {
    export_csv_filtered(data, f, path, |_| true)
}

pub fn export_csv_filtered(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    include: impl Fn(&str) -> bool,
) -> Result<()> {
    export_csv_options(data, f, path, include, false)
}

pub fn export_csv_options(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    include: impl Fn(&str) -> bool,
    spreadsheet: bool,
) -> Result<()> {
    let mut tmp = temporary(path)?;
    writeln!(
        tmp,
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\""
    )?;
    visit(data, f, |e| {
        if !include(&e.group) {
            return Ok(());
        }
        for (i, col) in [
            e.group.as_str(),
            e.field("Title"),
            e.field("UserName"),
            if e.field("OpenPGP Private Key").is_empty() {
                e.field("Password")
            } else {
                ""
            },
            e.field("URL"),
            e.field("Notes"),
        ]
        .iter()
        .enumerate()
        {
            if i > 0 {
                tmp.write_all(b",")?;
            }
            tmp.write_all(b"\"")?;
            if spreadsheet
                && (col
                    .trim_start()
                    .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
                    || col.starts_with(['\t', '\r', '\n']))
            {
                tmp.write_all(b"'")?;
            }
            for byte in col.as_bytes() {
                if *byte == b'"' {
                    tmp.write_all(b"\"")?;
                }
                tmp.write_all(&[*byte])?;
            }
            tmp.write_all(b"\"")?;
        }
        writeln!(tmp)?;
        Ok(())
    })?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    Ok(())
}
pub fn generate(length: usize) -> Result<Zeroizing<String>> {
    generate_with(length, [true, true, true, false], true, true)
}
pub fn generate_with(
    length: usize,
    classes: [bool; 4],
    exclude_alike: bool,
    ensure_every: bool,
) -> Result<Zeroizing<String>> {
    use rand::seq::{IndexedRandom, SliceRandom};
    let mut groups: [Vec<u8>; 4] = Default::default();
    for c in b'!'..=b'~' {
        let i = match c {
            b'a'..=b'z' => 0,
            b'A'..=b'Z' => 1,
            b'0'..=b'9' => 2,
            _ => 3,
        };
        if classes[i] && !(exclude_alike && b"lIO01|".contains(&c)) {
            groups[i].push(c);
        }
    }
    let pool = groups.concat();
    ensure!(
        !pool.is_empty() && (1..=1024).contains(&length),
        "invalid generator options"
    );
    let mut rng = rand::rng();
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    if ensure_every {
        for group in &groups {
            if let Some(c) = group.choose(&mut rng) {
                bytes.push(*c);
            }
        }
        ensure!(length >= bytes.len(), "too few characters");
    }
    while bytes.len() < length {
        bytes.push(
            *pool
                .choose(&mut rng)
                .expect("validated nonempty character pool"),
        );
    }
    bytes.shuffle(&mut rng);
    Ok(Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned()))
}
pub fn import_kdb(
    data: &[u8],
    password: &str,
    file: Option<&[u8]>,
    mut visit: impl FnMut(&Entry) -> Result<()>,
) -> Result<Vec<String>> {
    use crate::keys::{file_key, transform};

    use std::collections::HashMap;
    limits::validate(data, data.len() as u64)?;
    ensure!(data.len() >= 124, "file size");
    let mut src = data;
    ensure!(
        take::<8>(&mut src)? == [3, 217, 162, 154, 101, 251, 75, 181],
        "signature"
    );
    let flags = u32::from_le_bytes(take(&mut src)?);
    ensure!(
        matches!(flags & 10, 2 | 8) && u32::from_le_bytes(take(&mut src)?) >> 8 == 0x300,
        "unsupported legacy file"
    );
    let master = take::<16>(&mut src)?;
    let iv = take(&mut src)?;
    let groups = u32::from_le_bytes(take(&mut src)?);
    let entries = u32::from_le_bytes(take(&mut src)?);
    ensure!(groups <= 65536 && entries <= 100000, "record limit");
    let expected = take::<32>(&mut src)?;
    let seed = take(&mut src)?;
    let rounds = u32::from_le_bytes(take(&mut src)?);
    let open = |key: &Key| -> Result<Box<dyn Read + '_>> {
        if flags & 2 != 0 {
            Ok(Box::new(Cbc::<_, aes::Aes256>::new(
                src,
                src.len() as u64,
                key,
                iv,
            )?))
        } else {
            Ok(Box::new(Cbc::<_, twofish::Twofish>::new(
                src,
                src.len() as u64,
                key,
                iv,
            )?))
        }
    };
    let (legacy, _, bad) = encoding_rs::WINDOWS_1252.encode(password);
    let legacy = Zeroizing::new(legacy.into_owned());
    let mut verified = None;
    for pass in std::iter::once(password.as_bytes())
        .chain((!bad && legacy.as_slice() != password.as_bytes()).then_some(legacy.as_slice()))
    {
        let raw = Zeroizing::new(match file {
            None => hash(pass),
            Some(k) if pass.is_empty() => file_key(k),
            Some(k) => Sha256::new()
                .chain_update(hash(pass))
                .chain_update(file_key(k))
                .finalize()
                .into(),
        });
        let t = Locked::copy(transform(*raw, &seed, rounds.into())?)?;
        let key = Locked::copy(Zeroizing::new(Key::from(
            Sha256::new()
                .chain_update(master)
                .chain_update(t.as_slice())
                .finalize(),
        )))?;
        let mut digest = Sha256::new();
        if std::io::copy(&mut open(&key)?, &mut digest).is_ok() && digest.finalize()[..] == expected
        {
            verified = Some(key);
            break;
        }
    }
    let verified = verified.ok_or_else(|| anyhow::anyhow!("invalid legacy file or factors"))?;
    let mut records = |release: bool| -> Result<Vec<String>> {
        let mut reader = open(&verified)?;
        let mut names = HashMap::new();
        for i in 0..groups + entries {
            let mut id = None;
            let mut attachment = String::new();
            let mut entry = Entry::default();
            loop {
                let mut b = [0; 2];
                reader.read_exact(&mut b)?;
                let field = u16::from_le_bytes(b);
                let mut size = [0; 4];
                reader.read_exact(&mut size)?;
                let n = u32::from_le_bytes(size) as usize;
                ensure!(
                    n <= 1024 * 1024
                        || (i >= groups && field == 14 && n <= MAX_ATTACHMENTS && n <= data.len()),
                    "field size"
                );
                let mut bytes = Zeroizing::new(vec![0; n]);
                reader.read_exact(&mut bytes)?;
                let text = || -> Result<String> {
                    Ok(std::str::from_utf8(&bytes)?
                        .trim_end_matches('\0')
                        .replace("\r\n", "\n"))
                };
                match (i < groups, field) {
                    (_, 65535) => break,
                    (true, 1) | (false, 2) => {
                        id = Some(u32::from_le_bytes(bytes.as_slice().try_into()?))
                    }
                    (true, 2) => entry.group = text()?,
                    (false, 13) => attachment = text()?,
                    (false, 14) if !attachment.is_empty() => {
                        entry.legacy_attachment = Some((std::mem::take(&mut attachment), bytes))
                    }
                    (false, 4..=8) => entry.fields.push((
                        ["Title", "URL", "UserName", "Password", "Notes"][field as usize - 4]
                            .into(),
                        Zeroizing::new(text()?),
                    )),
                    _ => {}
                }
            }
            let id = id.ok_or_else(|| anyhow::anyhow!("missing group"))?;
            if i < groups {
                names.insert(id, entry.group);
            } else if !(entry.field("Title") == "Meta-Info" && entry.field("UserName") == "SYSTEM")
            {
                entry.group = names
                    .get(&id)
                    .ok_or_else(|| anyhow::anyhow!("invalid group"))?
                    .clone();
                if release {
                    visit(&entry)?;
                }
            }
        }
        ensure!(reader.read(&mut [0; 1])? == 0, "unexpected legacy data");
        Ok(names.into_values().collect())
    };
    records(false)?;
    records(true)
}

#[cfg(test)]
#[test]
fn interrupted_save() -> Result<()> {
    use std::process::Command;
    let original = include_bytes!("../tests/data/Compressed.kdbx");
    if let Some(path) = std::env::var_os("KEERUST_STAGING_TEST") {
        let mut f = Factors {
            password: Some(""),
            ..Default::default()
        };
        let db = Vault::open(original, &mut f)?;
        let _pending = stage(db, &mut f, Path::new(&path), false, None)?;
        std::process::exit(23);
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sample.kdbx");
    std::fs::write(&path, original)?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "vault::interrupted_save"])
        .env("KEERUST_STAGING_TEST", &path)
        .status()?;
    assert_eq!(status.code(), Some(23));
    assert_eq!(std::fs::read(&path)?, original);
    for entry in std::fs::read_dir(dir.path())? {
        let data = std::fs::read(entry?.path())?;
        assert_eq!(
            inspect(
                &data,
                &mut Factors {
                    password: Some(""),
                    ..Default::default()
                }
            )?
            .name,
            "Compressed"
        );
    }
    Ok(())
}

/// RQDBX fixes Argon2id at 512 MiB. The memory argument is retained for callers.
pub fn create_rqdbx(f: &mut Factors, path: &Path, _memory: Memory) -> Result<()> {
    indexed::create(None, f, path, None, None, &mut |_| Ok(()))?;
    Ok(())
}

/// Replace a gzip-compressed stream named `.rqdbx` with a verified indexed vault.
pub fn resave_gzip_rqdbx(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    mut progress: impl FnMut(u8) -> Result<()>,
) -> Result<Info> {
    let db = Vault::open(data, f)?;
    ensure!(
        db.modern.is_some() && db.gzip && gzip_rqdbx_candidate(path)?,
        "Not a gzip-compressed .rqdbx stream"
    );
    progress(0)?;
    indexed::create(Some(&db), f, path, None, Some(data), &mut progress)
}

pub fn convert(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    target: Format,
    memory: Memory,
) -> Result<Info> {
    convert_with_progress(data, f, path, target, memory, |_| Ok(()))
}

pub fn convert_with_progress(
    data: &[u8],
    f: &mut Factors,
    path: &Path,
    target: Format,
    memory: Memory,
    mut progress: impl FnMut(u8) -> Result<()>,
) -> Result<Info> {
    progress(0)?;
    ensure!(!path.try_exists()?, "destination exists");
    let db = Vault::open(data, f)?;
    let info = db.scan(false, |_| Ok(()), std::io::sink(), None)?;
    progress(25)?;
    let fingerprint = if target == Format::Legacy {
        Some(db.fingerprint()?)
    } else {
        None
    };
    let (_, mut tmp) = match target {
        Format::Rqdbx => return indexed::create(Some(&db), f, path, None, None, &mut progress),
        Format::Kdbx40 => {
            rqdbx::stage_kdbx4(Some(&db), f, path, rqdbx::Cost::new(memory), 0x40000)?
        }
        Format::Kdbx41 => {
            rqdbx::stage_kdbx4(Some(&db), f, path, rqdbx::Cost::new(memory), 0x40001)?
        }
        Format::Legacy => {
            ensure!(db.modern.is_some(), "already legacy");
            stage(db, f, path, false, None)?
        }
    };
    if let Some(expected) = fingerprint {
        std::io::Seek::rewind(&mut tmp)?;
        let mut saved = Vec::new();
        tmp.read_to_end(&mut saved)?;
        let check = Vault::open(&saved, f)?;
        ensure!(
            check.scan(false, |_| Ok(()), std::io::sink(), None)? == info
                && check.fingerprint()? == expected,
            "legacy verification failed"
        );
    }
    tmp.persist_noclobber(path)?;
    Ok(info)
}
