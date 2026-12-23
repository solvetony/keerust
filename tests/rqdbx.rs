use anyhow::Result;
use keerust::{keys::Factors, vault::*};
use std::fs;
fn password(p: &str) -> Factors<'_> {
    Factors {
        password: Some(p),
        ..Default::default()
    }
}
#[test]
fn migration() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, p) in [
        ("Format200", "a"),
        ("NewDatabase", "a"),
        ("ProtectedStrings", "masterpw"),
        ("Compressed", ""),
    ] {
        let original = fs::read(format!("tests/data/{name}.kdbx"))?;
        let dest = dir.path().join(format!("{name}.rqdbx"));
        let mut factors = password(p);
        let expected = inspect(&original, &mut factors)?;
        let _ = convert(&original, &mut factors, &dest, Format::Rqdbx, Memory::MiB64)?;
        assert_eq!(factors.rqkey, Some(dest.with_extension("rqkey")));
        let modern = fs::read(&dest)?;
        assert_eq!(inspect(&modern, &mut factors)?, expected);
        assert!(convert(&original, &mut factors, &dest, Format::Rqdbx, Memory::MiB64).is_err());
        assert_eq!(fs::read(&dest)?, modern);
        let back = dest.with_extension("legacy");
        convert(&modern, &mut factors, &back, Format::Legacy, Memory::MiB64)?;
        assert_eq!(inspect(&fs::read(back)?, &mut password(p))?, expected);
        factors.rqkey = Some(rqkey_path(&dest));
        if name == "ProtectedStrings" {
            visit(&modern, &mut factors, |e| {
                if e.field("Title") == "Sample Entry" {
                    assert_eq!(e.field("Password"), "ProtectedPassword");
                }
                Ok(())
            })?;
            rewrite(
                &modern,
                &mut factors,
                &dest,
                false,
                Some(Edit {
                    index: 0,
                    field: "Password",
                    value: "changed🔑",
                }),
            )?;
            let updated = fs::read(&dest)?;
            assert_ne!(updated, modern);
            assert_eq!(updated[8..12], modern[8..12]);
            let mut found = false;
            visit(&updated, &mut factors, |e| {
                found |= e.field("Password") == "changed🔑";
                Ok(())
            })?;
            assert!(found);
        }
    }
    Ok(())
}
#[test]
fn rqkey_is_required_and_can_move() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("personal.v1.rqdbx");
    let key = dir.path().join("personal.v1.rqkey");
    assert_eq!(rqkey_path(&path), key);
    let mut f = password("pw");
    create_rqdbx(&mut f, &path, Memory::MiB64)?;
    assert_eq!(f.rqkey.as_ref(), Some(&key));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(key.metadata()?.permissions().mode() & 0o077, 0);
    }
    let data = fs::read(&path)?;
    assert!(is_indexed(&data));
    assert!(!gzip_rqdbx_candidate(&path)?);
    let expected = inspect(&data, &mut f)?;
    assert!(inspect(&data, &mut password("pw")).is_err());

    let moved = dir.path().join("moved.rqkey");
    fs::rename(&key, &moved)?;
    assert!(inspect(&data, &mut f).is_err());
    let other = dir.path().join("other");
    create_rqdbx(&mut password("pw"), &other, Memory::MiB64)?;
    fs::copy(rqkey_path(&other), &key)?;
    assert!(inspect(&data, &mut f).is_err());
    f.rqkey = Some(moved);
    assert_eq!(inspect(&data, &mut f)?, expected);

    let cover = dir.path().join("cover.png");
    fs::write(&cover, include_bytes!("../assets/icons/keerust.png"))?;
    f.rqkey = Some(rqkey_image::embed(
        &cover,
        f.rqkey.as_deref().unwrap(),
        dir.path(),
        "hidden.png",
    )?);
    assert_eq!(inspect(&data, &mut f)?, expected);
    Ok(())
}

#[test]
fn cancelled_upgrade_discards_temporary_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("Personal");
    let mut f = password("");
    f.rqkey = Some("previous.rqkey".into());
    let error = convert_with_progress(
        include_bytes!("data/Compressed.kdbx"),
        &mut f,
        &dest,
        Format::Rqdbx,
        Memory::default(),
        |percent| {
            anyhow::ensure!(percent < 50, "cancelled");
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "cancelled");
    assert_eq!(f.rqkey, Some("previous.rqkey".into()));
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[test]
fn existing_rqkey_blocks_new_database() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("Personal");
    let key = dir.path().join("Personal.rqkey");
    fs::write(&key, b"keep this key")?;
    assert!(create_rqdbx(&mut password("pw"), &path, Memory::MiB64).is_err());
    assert!(!path.try_exists()?);
    assert_eq!(fs::read(&key)?, b"keep this key");
    assert!(
        convert(
            include_bytes!("data/Compressed.kdbx"),
            &mut password(""),
            &path,
            Format::Rqdbx,
            Memory::MiB64,
        )
        .is_err()
    );
    assert!(!path.try_exists()?);
    assert_eq!(fs::read(&key)?, b"keep this key");
    assert!(
        import_file(
            include_bytes!("data/basic.kdb"),
            &password("masterpw"),
            &mut password("pw"),
            &path,
        )
        .is_err()
    );
    assert!(!path.try_exists()?);
    assert_eq!(fs::read(&key)?, b"keep this key");

    fs::remove_file(&key)?;
    fs::write(&path, b"keep this database")?;
    assert!(create_rqdbx(&mut password("pw"), &path, Memory::MiB64).is_err());
    assert_eq!(fs::read(path)?, b"keep this database");
    assert!(!key.try_exists()?);
    Ok(())
}

#[test]
fn rejects_tampering() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test");
    let mut f = password("pw");
    create_rqdbx(&mut f, &path, Memory::MiB64)?;
    let data = fs::read(&path)?;
    assert_eq!(
        inspect(&data, &mut f)?,
        Info {
            groups: vec!["Root".into()],
            ..Info::default()
        }
    );
    f.password = Some("wrong");
    assert!(inspect(&data, &mut f).is_err());
    f.password = Some("pw");
    for i in [20, data.len() - 1, data.len() - 50] {
        let mut bad = data.clone();
        bad[i] ^= 1;
        assert!(visit(&bad, &mut f, |_| panic!("early release")).is_err());
    }
    assert!(inspect(&data[..data.len() - 36], &mut f).is_err());
    Ok(())
}
#[test]
fn independent_file() -> Result<()> {
    let data = include_bytes!("data/Example.kdbx");
    let mut f = password("sample");
    let info = inspect(data, &mut f)?;
    let mut titles = Vec::new();
    visit_titles(data, &mut f, |index, _, title| {
        titles.push((index, title.to_owned()));
        Ok(())
    })?;
    assert_eq!(titles, [(0, "Example".into())]);
    assert_eq!(info.attachment_hashes, [keerust::keys::hash(b"hello")]);
    let mut matched = false;
    visit(data, &mut f, |entry| {
        matched = entry.field("Title") == "Example" && entry.field("Password") == "dummy";
        Ok(())
    })?;
    assert!(matched);
    Ok(())
}

#[test]
fn resave_gzip_rqdbx_preserves_contents() -> Result<()> {
    let source = include_bytes!("data/Example.kdbx");
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("legacy.RQDBX");
    let kdbx = dir.path().join("source.kdbx");
    fs::write(&path, source)?;
    fs::write(&kdbx, source)?;
    assert!(gzip_rqdbx_candidate(&path)?);
    assert!(!gzip_rqdbx_candidate(&kdbx)?);
    let mut f = password("sample");
    let expected = inspect(source, &mut f)?;
    let error = resave_gzip_rqdbx(source, &mut f, &path, |percent| {
        anyhow::ensure!(percent < 50, "cancelled");
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "cancelled");
    assert_eq!(fs::read(&path)?, source);
    assert!(!rqkey_path(&path).exists());
    assert!(f.rqkey.is_none());
    let mut updates = Vec::new();
    assert_eq!(
        resave_gzip_rqdbx(source, &mut f, &path, |percent| {
            updates.push(percent);
            assert_eq!(fs::read(&path)?, source);
            Ok(())
        })?,
        expected
    );
    assert_eq!(updates, [0, 50, 75]);
    assert_eq!(f.rqkey, Some(rqkey_path(&path)));
    let saved = fs::read(&path)?;
    assert!(is_indexed(&saved));
    assert!(!gzip_rqdbx_candidate(&path)?);
    assert_eq!(inspect(&saved, &mut f)?, expected);
    assert_eq!(*read_field(&saved, &mut f, 0, "Password")?, "dummy");
    assert_eq!(*attachment(&saved, &mut f, 0, 0)?, b"hello");
    assert_eq!(fs::read(kdbx)?, source);
    Ok(())
}

#[test]
fn bounded_parameters_and_legacy_guard() -> Result<()> {
    let data = include_bytes!("data/Example.kdbx");
    let mut bad = data.to_vec();
    let end = header_end(&bad);
    let original = (64u64 * 1024 * 1024).to_le_bytes();
    let offset = bad[..end].windows(8).position(|s| s == original).unwrap();
    bad[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let checksum = keerust::keys::hash(&bad[..end]);
    bad[end..end + 32].copy_from_slice(&checksum);
    assert!(
        inspect(&bad, &mut password("sample"))
            .unwrap_err()
            .to_string()
            .contains("outside limits")
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("downgrade");
    let error = convert(
        data,
        &mut password("sample"),
        &path,
        Format::Legacy,
        Memory::MiB64,
    )
    .unwrap_err();
    assert!(error.to_string().contains("unsupported legacy metadata"));
    assert!(!path.exists());
    Ok(())
}

#[test]
fn authenticated_header_and_rekey() -> Result<()> {
    let data = include_bytes!("data/Example.kdbx");
    let mut altered = data.to_vec();
    let at = header_end(&altered);
    let salt = altered
        .windows(8)
        .position(|w| w == b"\x42\x01\x00\x00\x00S\x20\x00")
        .unwrap()
        + 10;
    altered[salt] ^= 1;
    let digest = keerust::keys::hash(&altered[..at]);
    altered[at..at + 32].copy_from_slice(&digest);
    assert!(inspect(&altered, &mut password("sample")).is_err());
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("rekey.rqdbx");
    let mut next = password("new");
    rekey(data, &mut password("sample"), &mut next, &out)?;
    assert_eq!(next.rqkey, Some(rqkey_path(&out)));
    let bytes = fs::read(out)?;
    assert_eq!(inspect(&bytes, &mut next)?.entries, 1);
    next.password = Some("sample");
    assert!(inspect(&bytes, &mut next).is_err());
    Ok(())
}

fn header_end(data: &[u8]) -> usize {
    let mut at = 12;
    loop {
        let id = data[at];
        at += 5 + u32::from_le_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
        if id == 0 {
            return at;
        }
    }
}

#[test]
fn isolated_fields_and_removal() -> Result<()> {
    let data = include_bytes!("data/Login.rqdbx");
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("Personal");
    let mut f = password("masterpw");
    f.rqkey = Some("tests/data/Login.rqkey".into());
    assert_eq!(*read_field(data, &mut f, 1, "UserName")?, "Tést🔑");
    assert!(read_field(data, &mut f, 1, "missing").is_err());
    assert_eq!(search_entries(data, &mut f, "tést")?, [1]);
    assert!(search_entries(data, &mut f, "sample")?.is_empty());
    let replacement = "longer 🔑".repeat(700);
    rewrite(
        data,
        &mut f,
        &path,
        false,
        Some(Edit {
            index: 1,
            field: "Password",
            value: &replacement,
        }),
    )?;
    let updated = fs::read(&path)?;
    let mut rows = vec![];
    visit(&updated, &mut f, |entry| {
        rows.push((
            entry.field("UserName").to_owned(),
            entry.field("Password").to_owned(),
        ));
        Ok(())
    })?;
    assert_eq!(
        rows,
        [
            ("keerust".into(), "sample".into()),
            ("Tést🔑".into(), replacement),
            ("third".into(), "☠".into())
        ]
    );
    assert!(remove_entry(&updated, &mut f, &path, 3).is_err());
    assert!(remove_entry(data, &mut f, &path, 1).is_err());
    assert!(remove_entry(include_bytes!("data/Login.kdbx"), &mut f, &path, 0).is_err());
    assert_eq!(fs::read(&path)?, updated);
    assert_eq!(remove_entry(&updated, &mut f, &path, 1)?.entries, 2);
    let saved = fs::read(&path)?;
    assert_eq!(*read_field(&saved, &mut f, 0, "Password")?, "sample");
    assert_eq!(*read_field(&saved, &mut f, 1, "UserName")?, "third");
    assert!(read_field(&saved, &mut f, 2, "UserName").is_err());
    Ok(())
}

fn file_version(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[8..12].try_into().expect("version field"))
}

#[test]
fn kdbx40_and_kdbx41_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let sources: [(&str, &str); 2] = [
        ("tests/data/Format400.kdbx", "t"),
        ("tests/data/Example.kdbx", "sample"),
    ];
    for (path, secret) in sources {
        let original = fs::read(path)?;
        let mut f = password(secret);
        let expected = inspect(&original, &mut f)?;
        for (target, version) in [
            (Format::Kdbx40, 0x40000u32),
            (Format::Kdbx41, 0x40001u32),
            (Format::Rqdbx, 0x40001u32),
        ] {
            let dest = dir.path().join(format!(
                "{}-{:?}",
                std::path::Path::new(path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("db"),
                target
            ));
            convert(&original, &mut f, &dest, target, Memory::MiB64)?;
            let saved = fs::read(&dest)?;
            assert_eq!(inspect(&saved, &mut f)?, expected);
            match target {
                Format::Rqdbx => assert!(is_indexed(&saved)),
                _ => assert_eq!(file_version(&saved), version),
            }
        }
    }
    Ok(())
}

#[test]
fn upgrade_and_downgrade_between_kdbx_versions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let original = fs::read("tests/data/Format400.kdbx")?;
    let mut f = password("t");
    let expected = inspect(&original, &mut f)?;
    let up = dir.path().join("up");
    convert(&original, &mut f, &up, Format::Kdbx41, Memory::MiB64)?;
    let upgraded = fs::read(&up)?;
    assert_eq!(file_version(&upgraded), 0x40001);
    assert_eq!(inspect(&upgraded, &mut password("t"))?, expected);
    let down = dir.path().join("down");
    convert(
        &upgraded,
        &mut password("t"),
        &down,
        Format::Kdbx40,
        Memory::MiB64,
    )?;
    let downgraded = fs::read(&down)?;
    assert_eq!(file_version(&downgraded), 0x40000);
    assert_eq!(inspect(&downgraded, &mut password("t"))?, expected);
    let modern = dir.path().join("rqdbx");
    convert(&downgraded, &mut f, &modern, Format::Rqdbx, Memory::MiB64)?;
    assert!(is_indexed(&fs::read(&modern)?));
    assert_eq!(inspect(&fs::read(&modern)?, &mut f)?, expected);
    let legacy = dir.path().join("legacy");
    let error = convert(
        &downgraded,
        &mut password("t"),
        &legacy,
        Format::Legacy,
        Memory::MiB64,
    )
    .unwrap_err();
    assert!(error.to_string().contains("unsupported legacy metadata"));
    assert!(!legacy.exists());
    Ok(())
}

#[test]
fn keepassxc_key_files_upgrade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw: [u8; 32] = std::array::from_fn(|i| i as u8);
    let xml1 = b"<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>AAECAwQFBgcICQoLDA0ODxAR\n EhMUFRYXGBkaGxwdHh8=</Data></Key></KeyFile>";
    let xml2 = b"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"630DCD29\">000102030405060708090A0B0C0D0E0F\n10111213 14151617 18191A1B 1C1D1E1F</Data></Key></KeyFile>";
    let mut bad = *xml2;
    let offset = bad.windows(8).position(|w| w == b"630DCD29").unwrap();
    bad[offset] = b'7';
    let mut f = Factors {
        file: Some(&raw),
        ..password("test")
    };
    let legacy = dir.path().join("source");
    rekey(
        include_bytes!("data/Compressed.kdbx"),
        &mut password(""),
        &mut f,
        &legacy,
    )?;
    let source = read_database(&legacy)?;
    let expected = inspect(&source, &mut f)?;
    for target in [Format::Kdbx40, Format::Kdbx41] {
        let path = dir.path().join(target.label());
        f.file = Some(&raw);
        convert(&source, &mut f, &path, target, Memory::MiB64)?;
        let data = read_database(&path)?;
        for file in [
            xml1.as_slice(),
            xml2.as_slice(),
            include_bytes!("data/SlotTwoXml.key"),
        ] {
            f.file = Some(file);
            assert_eq!(inspect(&data, &mut f)?, expected);
        }
        let dest = dir.path().join(format!("{target:?}-upgraded"));
        f.file = Some(&bad);
        let err = convert(&data, &mut f, &dest, Format::Rqdbx, Memory::MiB64).unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"));
        assert!(!dest.exists());
        f.file = Some(xml2);
        convert(&data, &mut f, &dest, Format::Rqdbx, Memory::MiB64)?;
        let saved = read_database(&dest)?;
        assert!(is_indexed(&saved));
        assert_eq!(inspect(&saved, &mut f)?, expected);
        assert_eq!(read_database(&path)?, data);
        f.file = Some(&raw);
        assert!(inspect(&saved, &mut f).is_err());
        f.file = None;
        assert!(inspect(&saved, &mut f).is_err());
        f.rqkey = None;
    }
    let old_raw = keerust::keys::hash(xml2);
    f.file = Some(&old_raw);
    let previous = dir.path().join("previous");
    rekey(
        include_bytes!("data/Compressed.kdbx"),
        &mut password(""),
        &mut f,
        &legacy,
    )?;
    convert(
        &read_database(&legacy)?,
        &mut f,
        &previous,
        Format::Kdbx41,
        Memory::MiB64,
    )?;
    f.file = Some(xml2);
    assert_eq!(inspect(&read_database(&previous)?, &mut f)?, expected);
    Ok(())
}
