use keerust::{keys::Factors, vault::*};
use std::{fs, path::Path};
fn data(name: &str) -> Vec<u8> {
    fs::read(Path::new("tests/data").join(name)).unwrap()
}
fn pw(p: &str) -> Factors<'_> {
    Factors {
        password: Some(p),
        ..Default::default()
    }
}
#[test]
fn original_readers() -> anyhow::Result<()> {
    for (file, password, name) in [
        ("NonAscii", "Δöض", "NonAsciiTest"),
        ("Compressed", "", "Compressed"),
        ("Format300", "a", "Test Database Format 0x00030000"),
        ("ProtectedStrings", "masterpw", "Protected Strings Test"),
    ] {
        let db = data(&format!("{file}.kdbx"));
        let info = inspect(&db, &mut pw(password))?;
        assert_eq!(info.name, name);
    }
    let db = data("ProtectedStrings.kdbx");
    assert!(search_catalog(&db, &mut pw("masterpw"), "Sample USER")?.contains(&0));
    assert!(search_catalog(&db, &mut pw("masterpw"), "ProtectedPassword")?.is_empty());
    let summary = entry_summary(&db, &mut pw("masterpw"), 0)?;
    assert!(summary.starts_with("Sample Entry\0Protected User Name\0"));
    assert!(!summary.contains("ProtectedPassword"));
    let mut count = 0;
    visit(&db, &mut pw("masterpw"), |entry| {
        if entry.field("Title") == "Sample Entry" {
            assert_eq!(entry.field("UserName"), "Protected User Name");
            assert_eq!(entry.field("Password"), "ProtectedPassword");
            assert_eq!(entry.field("TestProtected"), "ABC");
            assert_eq!(entry.field("TestUnprotected"), "DEF");
            count += 1;
        }
        Ok(())
    })?;
    assert_eq!(count, 1);
    let info = inspect(&data("Format200.kdbx"), &mut pw("a"))?;
    assert_eq!((info.history, info.attachments), (2, 3));
    assert!(
        info.attachment_hashes
            .contains(&keerust::keys::hash(b"this is a test"))
    );
    Ok(())
}
#[test]
fn file_keys() -> anyhow::Result<()> {
    for kind in ["Binary", "Hex", "Hashed", "Xml", "XmlBrokenBase64"] {
        let file = format!("FileKey{kind}");
        let key = data(&format!("{file}.key"));
        let info = inspect(
            &data(&format!("{file}.kdbx")),
            &mut Factors {
                file: Some(&key),
                ..Default::default()
            },
        )?;
        assert_eq!(info.name, format!("{file} Database"));
    }
    Ok(())
}
#[test]
fn rejects_invalid() {
    for (name, password) in [
        ("BrokenHeaderHash", ""),
        ("Compressed", "wrong"),
        ("bug392", "test"),
    ] {
        assert!(
            visit(
                &data(&format!("{name}.kdbx")),
                &mut pw(password),
                |_| panic!("released before validation")
            )
            .is_err()
        );
    }
}
#[test]
fn edit_repair_and_save() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let dst = dir.path().join("test.kdbx");
    for (name, password) in [
        ("NewDatabase", "a"),
        ("Format200", "a"),
        ("ProtectedStrings", "masterpw"),
        ("bug392", "test"),
    ] {
        let original = data(&format!("{name}.kdbx"));
        fs::write(&dst, &original)?;
        let repair = name == "bug392";
        let mut f = pw(password);
        if !repair {
            assert!(
                rewrite(
                    &original,
                    &mut f,
                    &dst,
                    false,
                    Some(Edit {
                        index: usize::MAX,
                        field: "Title",
                        value: "missing"
                    })
                )
                .is_err()
            );
            assert_eq!(fs::read(&dst)?, original);
        }
        let before = rewrite(
            &original,
            &mut f,
            &dst,
            repair,
            (!repair).then_some(Edit {
                index: 0,
                field: "Password",
                value: "<&🔒>",
            }),
        )?;
        let saved = fs::read(&dst)?;
        assert_ne!(saved, original);
        assert_eq!(&saved[8..12], &[1, 0, 3, 0]);
        let after = inspect(&saved, &mut f)?;
        assert_eq!(
            after,
            Info {
                repaired: false,
                ..before
            }
        );
        let mut first = true;
        visit(&saved, &mut f, |e| {
            if first {
                if repair {
                    assert_eq!(e.field("UserName"), "testuser€");
                    assert_eq!(e.field("Password"), "testpw");
                } else {
                    assert_eq!(e.field("Password"), "<&🔒>");
                }
                first = false;
            }
            Ok(())
        })?;
        assert!(!first);
    }
    Ok(())
}
#[test]
fn original_kdb_imports() -> anyhow::Result<()> {
    for (name, password, key) in [
        ("basic", "masterpw", ""),
        ("Twofish", "masterpw", ""),
        ("CP-1252", "„password”", ""),
        ("CompositeKey", "mypassword", "FileKeyHex"),
        ("FileKeyHex", "", "FileKeyHex"),
        ("FileKeyBinary", "", "FileKeyBinary"),
        ("FileKeyHashed", "", "FileKeyHashed"),
    ] {
        let file = (!key.is_empty()).then(|| data(&format!("{key}.key")));
        let mut found = false;
        let groups = import_kdb(
            &data(&format!("{name}.kdb")),
            password,
            file.as_deref(),
            |e| {
                if e.field("Title") == "Test entry" {
                    assert_eq!(e.field("Password"), "secretpassword");
                    assert_eq!(e.field("UserName"), "I");
                    let (name, blob) = e.legacy_attachment.as_ref().unwrap();
                    assert_eq!(name, "attachment.txt");
                    assert_eq!(blob.as_slice(), b"hello world\n");
                    found = true;
                }
                Ok(())
            },
        )?;
        if name == "basic" {
            assert!(found);
            assert!(groups.iter().any(|g| g == "Internet"));
        } else {
            assert!(groups.iter().any(|g| g == name));
        }
    }
    Ok(())
}
#[test]
fn csv_search_generation() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("entries.csv");
    let db = data("ProtectedStrings.kdbx");
    let mut f = pw("masterpw");
    visit(&db, &mut f, |e| {
        if e.matches("sample ENTRY") {
            assert!(!e.matches("ProtectedPassword"));
        }
        Ok(())
    })?;
    export_csv(&db, &mut f, &path)?;
    let csv = fs::read_to_string(&path)?;
    assert!(csv.starts_with("\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n"));
    assert!(csv.contains("\"Sample Entry\",\"Protected User Name\",\"ProtectedPassword\""));
    let target = dir.path().join("formula");
    rewrite(
        &db,
        &mut f,
        &target,
        false,
        Some(Edit {
            index: 0,
            field: "Title",
            value: "=1+2",
        }),
    )?;
    let changed = fs::read(target)?;
    let sheet = dir.path().join("sheet.csv");
    export_csv_options(&changed, &mut f, &sheet, |_| true, true)?;
    assert!(fs::read_to_string(sheet)?.contains("\"'=1+2\""));
    assert!(generate(0).is_err());
    assert_eq!(generate(32)?.len(), 32);
    Ok(())
}
#[test]
fn xml_validation() -> anyhow::Result<()> {
    for (name, strict, relaxed) in [
        ("BrokenNoGroupUuid", false, true),
        ("BrokenNoEntryUuid", false, true),
        ("BrokenNoRootGroup", false, false),
        ("BrokenTwoRoots", false, false),
        ("BrokenTwoRootGroups", false, false),
        ("BrokenGroupReference", true, true),
        ("BrokenDeletedObjects", false, true),
        ("BrokenDifferentEntryHistoryUuid", false, true),
        ("EmptyUuids", true, true),
    ] {
        let xml = data(&format!("{name}.xml"));
        assert_eq!(inspect_xml(&xml, true).is_ok(), strict, "{name}");
        assert_eq!(inspect_xml(&xml, false).is_ok(), relaxed, "{name}");
    }
    let info = inspect_xml(&data("NewDatabase.xml"), true)?;
    assert_eq!(
        (info.icons, info.deleted, info.entries, info.history),
        (1, 2, 4, 2)
    );
    assert!(
        info.attachment_hashes
            .contains(&keerust::keys::hash(b"abcdefghijk"))
    );
    Ok(())
}
#[test]
fn generation_and_limits() -> anyhow::Result<()> {
    let p = generate(16)?;
    assert!(
        p.bytes().any(|c| c.is_ascii_uppercase())
            && p.bytes().any(|c| c.is_ascii_lowercase())
            && p.bytes().any(|c| c.is_ascii_digit())
    );
    assert!(
        p.chars()
            .all(|c| c.is_ascii_alphanumeric() && !"lIO01".contains(c))
    );
    assert!(generate(2).is_err());
    assert!(generate_with(16, [false; 4], false, false).is_err());
    assert!(
        generate_with(16, [false, false, false, true], true, true)?
            .chars()
            .all(|c| c.is_ascii_punctuation() && c != '|')
    );
    let original = data("Compressed.kdbx");
    let dst = tempfile::NamedTempFile::new()?;
    fs::write(dst.path(), &original)?;
    assert!(rewrite(&original, &mut pw("bad"), dst.path(), false, None).is_err());
    assert_eq!(fs::read(dst.path())?, original);
    for n in [0, 8, 25, original.len() - 16, original.len() - 1] {
        assert!(visit(&original[..n], &mut pw(""), |_| panic!("early release")).is_err());
    }
    Ok(())
}
#[test]
fn words_across_fields() -> anyhow::Result<()> {
    let mut found = false;
    visit(&data("ProtectedStrings.kdbx"), &mut pw("masterpw"), |e| {
        if e.field("Title") == "Sample Entry" {
            found = true;
            assert!(e.matches("  SAMPLE    name "));
            assert!(e.matches(""));
            assert!(!e.matches("Sample xyzzy"));
            assert!(!e.matches_case("sample", true));
            assert!(!e.matches("ABC"));
            assert!(!e.matches("ProtectedPassword"));
        }
        Ok(())
    })?;
    assert!(found);
    Ok(())
}
