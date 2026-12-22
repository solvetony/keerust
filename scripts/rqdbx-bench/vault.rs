use super::*;
use rand::{RngCore, SeedableRng, rngs::StdRng};
#[cfg(test)]
use std::time::Instant;

fn fixture(n: usize, factors: &mut Factors) -> Result<Vec<u8>> {
    let template = include_bytes!("../../tests/data/Compressed.kdbx");
    assert_eq!(&template[8..12], &[1, 0, 3, 0]);
    let db = Vault::open(template, factors)?;
    let mut data = template[..template.len() - db.body.len() as usize].to_vec();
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
    let mut rng = StdRng::seed_from_u64(42);
    for id in [2, 0, 1] {
        let mut bytes = vec![0u8; n / 3];
        rng.fill_bytes(&mut bytes[..n * 3 / 10]);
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
        "</Binaries></Meta><Root><Group><UUID>{}</UUID><Name>Root</Name>",
        B64.encode([1; 16])
    )?;
    for i in 0..1000u32 {
        write!(
            xml,
            "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>Test {i}</Value></String>",
            B64.encode((i as u128 + 2).to_le_bytes())
        )?;
        if i < 3 {
            write!(
                xml,
                r#"<Binary><Key>file{i}</Key><Value Ref="{i}"/></Binary>"#
            )?;
        }
        xml.write_all(b"</Entry>")?;
    }
    xml.write_all(b"</Group></Root></KeePassFile>")?;
    xml.finish()?.finish()?;
    Ok(data)
}

pub fn source(mb: usize, f: &mut Factors) -> Result<(Vec<u8>, usize)> {
    let target = mb * 1_000_000;
    let mut n = target;
    let data = loop {
        let buf = fixture(n, f)?;
        if (target - 50000..=target).contains(&buf.len()) {
            break buf;
        }
        let next = n * (target - 25000) / buf.len();
        ensure!(next != n && next < 128_000_000, "fixture size");
        n = next;
    };
    Ok((data, n))
}

#[cfg(not(test))]
pub fn upgrade(data: &[u8], old: &mut Factors, new: &mut Factors, path: &Path) -> Result<()> {
    let db = Vault::open(data, old)?;
    db.scan(false, |_| Ok(()), std::io::sink(), None)?;
    let (_, tmp) = rqdbx::stage(Some(&db), new, path, rqdbx::Cost::MAXIMUM, None)?;
    tmp.persist_noclobber(path)?;
    Ok(())
}

thread_local! {
    pub static KDF: std::cell::RefCell<Vec<f64>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[test]
fn rqbench_database() -> Result<()> {
    set_file_limits([256; 7])?;
    let dir = tempfile::tempdir()?;
    let mut f = Factors {
        password: Some(""),
        ..Default::default()
    };
    for mb in [50usize, 100] {
        let (data, n) = source(mb, &mut f)?;
        let info = inspect(&data, &mut f)?;
        assert_eq!((info.entries, info.attachments), (1000, 3));
        println!(
            "SOURCE,{mb},{},{},{}",
            data.len(),
            n / 3 * 3,
            Vault::open(&data, &mut f)?.rounds
        );
        let dest = dir.path().join("vault");
        for trial in 1..=3 {
            let t = Instant::now();
            let out = convert(&data, &mut f, &dest, Format::Rqdbx, Memory::default())?;
            let conversion = t.elapsed().as_secs_f64();
            assert_eq!(out.attachment_hashes, info.attachment_hashes);
            let size = dest.metadata()?.len();
            let t = Instant::now();
            let mut count = 0;
            visit_catalog_with_progress(&read_database(&dest)?, &mut f, |_, _, _, _, _| {
                count += 1;
                Ok(())
            })?;
            let open = t.elapsed().as_secs_f64();
            assert_eq!(count, 1000);
            let t = Instant::now();
            assert_eq!(*read_field_at(&dest, &mut f, 999, "Title")?, "Test 999");
            let read = t.elapsed().as_secs_f64();
            let t = Instant::now();
            edit_fields_at(&dest, &mut f, 999, &[("Title", "Changed")])?;
            let edit = t.elapsed().as_secs_f64();
            let saved = read_database(&dest)?;
            assert_eq!(
                inspect(&saved, &mut f)?.attachment_hashes,
                info.attachment_hashes
            );
            assert_eq!(*read_field_at(&dest, &mut f, 999, "Title")?, "Changed");
            println!(
                "EMBEDDED,{mb},512,{trial},{size},{conversion:.4},{open:.4},{read:.4},{edit:.4}"
            );
            std::fs::remove_file(&dest)?;
        }
    }
    Ok(())
}
