use aes::{
    Aes256,
    cipher::{BlockEncrypt, KeyInit},
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};
pub type Key = [u8; 32];
pub fn hash(bytes: &[u8]) -> Key {
    Sha256::digest(bytes).into()
}

pub enum Reply {
    Response([u8; 20]),
    Touch,
    Error,
}
pub trait Device {
    fn first(&mut self) -> Result<u32>;
    fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply;
}
pub fn detect(device: &mut dyn Device) -> Result<Vec<(u8, String)>> {
    let serial = device.first()?;
    Ok((1..=2)
        .filter_map(|slot| probe_slot(device, serial, slot).map(|name| (slot, name)))
        .collect())
}

pub fn probe_slot(device: &mut dyn Device, serial: u32, slot: u8) -> Option<String> {
    if !matches!(slot, 1 | 2) {
        return None;
    }
    let mut probe = [63; 64];
    probe[0] = rand::random();
    let mode = match device.send(slot, false, &probe) {
        Reply::Touch => "Press",
        Reply::Response(mut r) => {
            r.zeroize();
            "Passive"
        }
        Reply::Error => return None,
    };
    Some(format!(
        "YubiKey[{serial}] Challenge Response - Slot {slot} - {mode}"
    ))
}
pub fn recovery(secret: &[u8], seed: &Key, fixed: bool) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(seed);
    if fixed {
        mac.update(&[32; 32]);
    }
    mac.finalize().into_bytes().into()
}
#[derive(Default)]
pub struct Factors<'a> {
    pub rqkey: Option<std::path::PathBuf>,
    pub password: Option<&'a str>,
    pub file: Option<&'a [u8]>,
    pub token: Option<(&'a mut dyn Device, u8)>,
}
pub fn file_key(bytes: &[u8]) -> Key {
    parse_file_key(bytes).0
}

pub fn file_key_format(bytes: &[u8]) -> &'static str {
    if key_document(bytes, &mut Zeroizing::default()).is_some() {
        return "XML";
    }
    let (mut key, format) = parse_file_key(bytes);
    key.zeroize();
    format
}

fn parse_file_key(bytes: &[u8]) -> (Key, &'static str) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        let mut raw = Zeroizing::new([0; 32]);
        if let Ok(doc) = roxmltree::Document::parse(s)
            && doc.root_element().has_tag_name("KeyFile")
            && doc
                .descendants()
                .any(|n| n.has_tag_name("Version") && n.text() == Some("1.00"))
            && let Some(data) = doc
                .descendants()
                .find(|n| n.has_tag_name("Data"))
                .and_then(|n| n.text())
            && BASE64_STANDARD.decode_slice(data.trim(), raw.as_mut_slice()) == Ok(32)
        {
            return (*raw, "XML");
        }
        if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return (
                std::array::from_fn(|i| {
                    u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("validated ASCII hex pair")
                }),
                "hex",
            );
        }
    }
    match bytes.try_into() {
        Ok(key) => (key, "binary"),
        Err(_) => (hash(bytes), "SHA-256"),
    }
}
const XML_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

fn key_document<'a>(
    bytes: &'a [u8],
    utf16: &'a mut Zeroizing<String>,
) -> Option<roxmltree::Document<'a>> {
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let (encoding, offset) = encoding_rs::Encoding::for_bom(bytes)?;
        **utf16 = encoding
            .decode_without_bom_handling_and_without_replacement(&bytes[offset..])?
            .into_owned();
        utf16.as_str()
    } else {
        std::str::from_utf8(bytes).ok()?
    };
    let doc = roxmltree::Document::parse(text).ok()?;
    doc.root_element().has_tag_name("KeyFile").then_some(doc)
}

pub(crate) fn keepassx_xml(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut utf16 = Zeroizing::default();
    let doc = key_document(bytes, &mut utf16)?;
    let root = doc.root_element();
    let meta = root.children().rfind(|n| n.has_tag_name("Meta"))?;
    if !meta
        .children()
        .any(|n| n.has_tag_name("Version") && n.text() == Some("1.00"))
    {
        return None;
    }
    let key = root.children().rfind(|n| n.has_tag_name("Key"))?;
    let data = key.children().rfind(|n| n.has_tag_name("Data"))?;
    if data.children().any(|n| n.is_element()) {
        return None;
    }
    let value = data.text()?;
    let normal = Zeroizing::new(file_key(bytes));
    // KeePassX validates untrimmed Base64 and accepts any nonempty decoded length.
    let alternate = match XML_BASE64.decode(value).map(Zeroizing::new) {
        Ok(decoded) if !decoded.is_empty() => decoded,
        _ => Zeroizing::new(hash(bytes).to_vec()),
    };
    (alternate.as_slice() != normal.as_slice()).then_some(alternate)
}

fn xml_hex(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid XML key file hex data"
    );
    let mut data = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for i in (0..text.len()).step_by(2) {
        data.push(u8::from_str_radix(&text[i..i + 2], 16)?);
    }
    Ok(data)
}

pub(crate) fn keepassxc_xml(bytes: &[u8]) -> Result<Option<Zeroizing<Key>>> {
    let mut utf16 = Zeroizing::default();
    let Some(doc) = key_document(bytes, &mut utf16) else {
        return Ok(None);
    };
    let root = doc.root_element();
    let field = |parent, child| {
        root.children()
            .find(|n| n.has_tag_name(parent))
            .and_then(|p| p.children().find(|n| n.has_tag_name(child)))
    };
    let version = field("Meta", "Version")
        .and_then(|n| n.text())
        .ok_or_else(|| anyhow::anyhow!("Missing XML key file version"))?;
    let node = field("Key", "Data").ok_or_else(|| anyhow::anyhow!("Missing XML key file data"))?;
    ensure!(
        !node.children().any(|n| n.is_element()),
        "Invalid XML key file data"
    );
    let text = Zeroizing::new(
        node.text()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    ensure!(!text.is_empty(), "Empty XML key file data");
    let data = if version.starts_with("1.0") {
        Zeroizing::new(
            XML_BASE64
                .decode(text.as_bytes())
                .map_err(|_| anyhow::anyhow!("Invalid XML key file Base64"))?,
        )
    } else if version == "2.0" {
        let data = xml_hex(&text)?;
        let checksum = xml_hex(node.attribute("Hash").unwrap_or_default())?;
        ensure!(
            checksum.as_slice() == &hash(&data)[..4],
            "XML key file checksum mismatch"
        );
        data
    } else {
        bail!("Unsupported XML key file version");
    };
    // KeePassXC copies at most 32 bytes into a zero-initialized key.
    let mut key = Zeroizing::new([0; 32]);
    let n = data.len().min(key.len());
    key[..n].copy_from_slice(&data[..n]);
    Ok(Some(key))
}

pub fn transform(key: Key, seed: &Key, rounds: u64) -> Result<Zeroizing<Key>> {
    let mut key = Zeroizing::new(key);
    ensure!(
        (1..=10_000_000).contains(&rounds),
        "AES transform rounds ({rounds}) outside the supported range of 1 to 10,000,000"
    );
    let cipher = Aes256::new(seed.into());
    for _ in 0..rounds {
        for part in key.as_chunks_mut::<16>().0 {
            cipher.encrypt_block(part.into())
        }
    }
    Ok(Zeroizing::new(hash(key.as_slice())))
}
impl Factors<'_> {
    fn components(&self, xml: Option<&[u8]>) -> Result<Sha256> {
        ensure!(
            self.password.is_some() || self.file.is_some() || self.token.is_some(),
            "missing factors"
        );
        let mut h = Sha256::new();
        if let Some(p) = self.password {
            h.update(hash(p.as_bytes()))
        }
        if let Some(data) = xml {
            h.update(data);
        } else if let Some(f) = self.file {
            h.update(file_key(f))
        }
        Ok(h)
    }
    pub fn transformed(&self, seed: &Key, rounds: u64) -> Result<Zeroizing<Key>> {
        self.transformed_with_xml(seed, rounds, None)
    }
    pub(crate) fn transformed_with_xml(
        &self,
        seed: &Key,
        rounds: u64,
        xml: Option<&[u8]>,
    ) -> Result<Zeroizing<Key>> {
        transform(self.components(xml)?.finalize().into(), seed, rounds)
    }
    pub(crate) fn composite(&mut self, salt: &Key) -> Result<Zeroizing<Key>> {
        let response = self.challenge(salt)?;
        self.composite_with(None, response.as_deref())
    }
    pub(crate) fn composite_with(
        &self,
        xml: Option<&Key>,
        response: Option<&Key>,
    ) -> Result<Zeroizing<Key>> {
        let mut h = self.components(xml.map(Key::as_slice))?;
        if let Some(digest) = response {
            h.update(digest);
        }
        Ok(Zeroizing::new(h.finalize().into()))
    }
    pub fn final_key(&mut self, seed: &Key, t: &Key) -> Result<Zeroizing<Key>> {
        Ok(Zeroizing::new(
            self.legacy_prefix(seed)?.chain_update(t).finalize().into(),
        ))
    }
    pub(crate) fn legacy_prefix(&mut self, seed: &Key) -> Result<Sha256> {
        let mut h = Sha256::new();
        h.update(seed);
        if let Some(digest) = self.challenge(seed)? {
            h.update(digest.as_slice());
        }
        Ok(h)
    }
    pub(crate) fn challenge(&mut self, seed: &Key) -> Result<Option<Zeroizing<Key>>> {
        if let Some((dev, slot)) = &mut self.token {
            ensure!(matches!(*slot, 1 | 2), "invalid slot");
            let mut input = [32; 64];
            input[..32].copy_from_slice(seed);
            let mut response = dev.send(*slot, true, &input);
            if matches!(response, Reply::Error) {
                dev.first()?;
                response = dev.send(*slot, true, &input);
            }
            let Reply::Response(mut r) = response else {
                bail!("challenge failed")
            };
            let digest = Zeroizing::new(hash(&r));
            r.zeroize();
            return Ok(Some(digest));
        }
        Ok(None)
    }
}

#[test]
fn keepassx_xml_key_interpretations() {
    let xml = |value: &str| {
        format!(
            "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{value}</Data></Key></KeyFile>"
        )
    };
    let standard = BASE64_STANDARD.encode([1u8; 32]);
    assert!(keepassx_xml(xml(&standard).as_bytes()).is_none());
    for value in ["", "yy", "AA=A", "AQID\n"] {
        assert!(keepassx_xml(xml(value).as_bytes()).is_none());
    }
    let padded = xml(&format!(" {standard} "));
    assert_eq!(
        keepassx_xml(padded.as_bytes()).unwrap().as_slice(),
        hash(padded.as_bytes())
    );
    assert_eq!(
        keepassx_xml(xml("AB==").as_bytes()).unwrap().as_slice(),
        [0]
    );
    let utf16: Vec<u8> = format!("\u{feff}{}", xml("AQID"))
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(keepassx_xml(&utf16).unwrap().as_slice(), [1, 2, 3]);
    assert!(keepassx_xml(b"arbitrary bytes").is_none());
}

#[test]
fn keepassxc_xml_key_lengths_and_validation() -> Result<()> {
    let xml = |data: &str| {
        format!(
            "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{data}</Data></Key></KeyFile>"
        )
    };
    let mut expected = [0u8; 32];
    expected[..3].copy_from_slice(&[1, 2, 3]);
    assert_eq!(*keepassxc_xml(xml("AQID").as_bytes())?.unwrap(), expected);
    for invalid in ["", "yy", "AA=A"] {
        assert!(keepassxc_xml(xml(invalid).as_bytes()).is_err());
    }
    let invalid = br#"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="12345678">G1</Data></Key></KeyFile>"#;
    assert!(keepassxc_xml(invalid).is_err());
    assert_eq!(file_key_format(xml("AQID").as_bytes()), "XML");
    Ok(())
}
