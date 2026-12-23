use super::*;
use std::sync::RwLock;

pub const FILE_TYPES: [&str; 7] = [
    "RQDBX 1.0",
    "KDB 1.x",
    "KDBX 2.x",
    "KDBX 3.0",
    "KDBX 3.1",
    "KDBX 4.0",
    "KDBX 4.1",
];
pub type FileLimits = [u16; FILE_TYPES.len()];
pub const DEFAULT_LIMITS: FileLimits = [100; FILE_TYPES.len()];
pub const MAX_MB: u16 = 256;
static LIMITS: RwLock<FileLimits> = RwLock::new(DEFAULT_LIMITS);

pub fn set_file_limits(limits: FileLimits) -> Result<()> {
    ensure!(
        limits.iter().all(|v| (1..=MAX_MB).contains(v)),
        "Invalid database file limits"
    );
    *LIMITS
        .write()
        .map_err(|_| anyhow::anyhow!("File limits unavailable"))? = limits;
    Ok(())
}

fn kind(header: &[u8]) -> Result<usize> {
    if indexed::is_indexed(header) {
        return Ok(0);
    }
    if header.starts_with(&[3, 217, 162, 154, 101, 251, 75, 181]) {
        return Ok(1);
    }
    ensure!(
        header.starts_with(&[3, 217, 162, 154, 103, 251, 75, 181]),
        "signature"
    );
    let version = u32::from_le_bytes(take(&mut &header[8..])?);
    Ok(match version {
        0x20000..=0x2ffff => 2,
        0x30000 => 3,
        0x30001..=0x3ffff => 4,
        rqdbx::VERSION_40 => 5,
        rqdbx::VERSION_41 => 6,
        _ => bail!("unsupported version"),
    })
}

fn check(index: usize, size: u64, limits: &FileLimits) -> Result<u64> {
    let mb = limits[index];
    let max = u64::from(mb) * 1_000_000;
    ensure!(
        size <= max,
        "{} exceeds the {mb} MB file limit. Adjust it in Settings.",
        FILE_TYPES[index]
    );
    Ok(max)
}

pub(super) fn validate(header: &[u8], size: u64) -> Result<u64> {
    let limits = LIMITS
        .read()
        .map_err(|_| anyhow::anyhow!("File limits unavailable"))?;
    check(kind(header)?, size, &limits)
}

pub(super) fn indexed_size(size: u64) -> Result<()> {
    let limits = LIMITS
        .read()
        .map_err(|_| anyhow::anyhow!("File limits unavailable"))?;
    check(0, size, &limits)?;
    Ok(())
}

pub fn file_description(path: &Path) -> Result<(&'static str, u64)> {
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Select a database file");
    let mut header = [0; 100];
    file.read_exact(&mut header)?;
    Ok((FILE_TYPES[kind(&header)?], metadata.len()))
}

/// Old stream files can share the .rqdbx extension with indexed vaults.
pub fn gzip_rqdbx_candidate(path: &Path) -> Result<bool> {
    use std::io::{Seek, SeekFrom};
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rqdbx"))
    {
        return Ok(false);
    }
    let mut file = std::fs::File::open(path)?;
    if !matches!(kind(&take::<12>(&mut file)?), Ok(5 | 6)) {
        return Ok(false);
    }
    // Compression is one of the supported KDBX 4 header fields; no payload reads are needed.
    for _ in 0..6 {
        let [id] = take(&mut file)?;
        let size = u32::from_le_bytes(take(&mut file)?);
        match id {
            0 => break,
            3 => return Ok(size == 4 && u32::from_le_bytes(take(&mut file)?) == 1),
            _ => file.seek(SeekFrom::Current(i64::from(size)))?,
        };
    }
    Ok(false)
}

pub fn read_database(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(72).read_to_end(&mut bytes)?;
    let max = validate(&bytes, file.metadata()?.len())?;
    file.take(max + 1 - bytes.len() as u64)
        .read_to_end(&mut bytes)?;
    validate(&bytes, bytes.len() as u64)?;
    Ok(bytes)
}

pub(super) fn matches_snapshot(path: &Path, source: &[u8]) -> Result<bool> {
    let mut file = std::fs::File::open(path)?;
    if file.metadata()?.len() != source.len() as u64 {
        return Ok(false);
    }
    let mut bytes = [0; 64 * 1024];
    for chunk in source.chunks(bytes.len()) {
        if let Err(error) = file.read_exact(&mut bytes[..chunk.len()]) {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(false);
            }
            return Err(error.into());
        }
        if bytes[..chunk.len()] != *chunk {
            return Ok(false);
        }
    }
    Ok(file.read(&mut bytes[..1])? == 0)
}

#[cfg(test)]
#[test]
fn independent_file_limits() -> Result<()> {
    let mut limits = DEFAULT_LIMITS;
    for (i, version) in [0u32, 0, 0x20000, 0x30000, 0x30001, 0x40000, 0x40001]
        .into_iter()
        .enumerate()
    {
        let mut header = vec![3, 217, 162, 154, 103, 251, 75, 181];
        header.extend(version.to_le_bytes());
        if i == 0 {
            header = b"SQLite format 3\0".to_vec();
            header.resize(68, 0);
            header.extend(b"RQD1");
        } else if i == 1 {
            header[4] = 101;
        }
        let index = kind(&header)?;
        assert_eq!(index, i);
        assert_eq!(check(index, 100_000_000, &limits)?, 100_000_000);
        assert!(check(index, 100_000_001, &limits).is_err());
        limits[i] = 110 + i as u16;
        assert_eq!(
            check(index, 100_000_001, &limits)?,
            u64::from(limits[i]) * 1_000_000
        );
    }
    Ok(())
}

#[test]
fn large_legacy_attachment_round_trip() -> Result<()> {
    let original = include_bytes!("../../tests/data/Compressed.kdbx");
    let mut factors = Factors {
        password: Some(""),
        ..Default::default()
    };
    let db = Vault::open(original, &mut factors)?;
    assert!(db.gzip);
    let mut data = original[..original.len() - db.body.len() as usize].to_vec();
    let writer = Encoder::new(
        &mut data,
        &db.key,
        db.iv.as_slice().try_into()?,
        Some(&db.start),
    )?;
    let mut gz = GzEncoder::new(writer, Compression::none());
    write!(
        gz,
        r#"<KeePassFile><Meta><HeaderHash>{}</HeaderHash><Binaries><Binary ID="0">"#,
        B64.encode(db.header)
    )?;
    let block = vec![b'A'; 1024 * 1024];
    for _ in 0..94 {
        gz.write_all(&block)?;
    }
    write!(
        gz,
        r#"</Binary></Binaries></Meta><Root><Group><UUID>{}</UUID><Name>Root</Name><Entry><UUID>{}</UUID><String><Key>Title</Key><Value>Large</Value></String><Binary><Key>file</Key><Value Ref="0"/></Binary></Entry></Group></Root></KeePassFile>"#,
        B64.encode([1; 16]),
        B64.encode([2; 16])
    )?;
    gz.finish()?.finish()?;
    assert!((98_000_000..100_000_000).contains(&data.len()));
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("converted");
    let info = convert(&data, &mut factors, &target, Format::Rqdbx, Memory::MiB64)?;
    assert_eq!(info.attachments, 1);
    assert!(target.metadata()?.len() > 64 * 1024 * 1024);
    let reopened = inspect(&read_database(&target)?, &mut factors)?;
    assert_eq!(info.attachment_hashes, reopened.attachment_hashes);
    Ok(())
}

#[test]
fn compressed_attachments_in_keepassx_hash_order() -> Result<()> {
    let source = include_bytes!("../../tests/data/Compressed.kdbx");
    let mut factors = Factors {
        password: Some(""),
        ..Default::default()
    };
    let db = Vault::open(source, &mut factors)?;
    let mut data = source[..source.len() - db.body.len() as usize].to_vec();
    let writer = Encoder::new(
        &mut data,
        &db.key,
        db.iv.as_slice().try_into()?,
        Some(&db.start),
    )?;
    let mut xml = GzEncoder::new(writer, Compression::fast());
    write!(
        xml,
        "<KeePassFile><Meta><HeaderHash>{}</HeaderHash><Binaries>",
        B64.encode(db.header)
    )?;
    let mut expected = [[0; 32]; 3];
    for id in [2, 0, 1] {
        let bytes = vec![id as u8 + 1; 20_000_000];
        expected[id] = hash(&bytes);
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&bytes)?;
        write!(
            xml,
            r#"<Binary ID="{id}" Compressed="True">{}</Binary>"#,
            B64.encode(gz.finish()?)
        )?;
    }
    write!(
        xml,
        "</Binaries></Meta><Root><Group><UUID>{}</UUID><Name>Root</Name><Entry><UUID>{}</UUID>",
        B64.encode([1; 16]),
        B64.encode([2; 16])
    )?;
    for id in 0..3 {
        write!(
            xml,
            r#"<Binary><Key>file{id}</Key><Value Ref="{id}"/></Binary>"#
        )?;
    }
    xml.write_all(b"</Entry></Group></Root></KeePassFile>")?;
    xml.finish()?.finish()?;
    assert_eq!(inspect(&data, &mut factors)?.attachment_hashes, expected);
    let mut damaged = data.clone();
    damaged[data.len() / 2] ^= 1;
    let err = inspect(&damaged, &mut factors).unwrap_err();
    assert!(
        !err.to_string()
            .contains("Cannot verify the legacy database")
    );
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("converted");
    convert(&data, &mut factors, &target, Format::Rqdbx, Memory::MiB64)?;
    let saved = read_database(&target)?;
    assert_eq!(inspect(&saved, &mut factors)?.attachment_hashes, expected);
    for (i, digest) in expected.iter().enumerate() {
        assert_eq!(hash(&attachment(&saved, &mut factors, 0, i)?), *digest);
    }
    Ok(())
}
