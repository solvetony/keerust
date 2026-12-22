use anyhow::Result;
use keerust::{
    keys::Factors,
    vault::{self, Mutation::*},
};
use std::fs;

fn pw(p: &str) -> Factors<'_> {
    Factors {
        password: Some(p),
        ..Default::default()
    }
}

#[test]
fn manage_formats() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, password) in [
        ("Login.rqdbx", "masterpw"),
        ("ProtectedStrings.kdbx", "masterpw"),
        ("Example.kdbx", "sample"),
    ] {
        let path = dir.path().join(name);
        fs::copy(format!("tests/data/{name}"), &path)?;
        let original = fs::read(&path)?;
        let f = &mut pw(password);
        if name == "Login.rqdbx" {
            let key = dir.path().join("moved.rqkey");
            fs::copy("tests/data/Login.rqkey", &key)?;
            f.rqkey = Some(key);
        }
        let start = vault::inspect(&original, f)?;
        let count = start.entries;
        vault::modify(&path, f, 0, GroupAdd("Test"))?;
        let group = start.groups.len();
        vault::modify(&path, f, group, GroupRename("Edit & <"))?;
        vault::modify(
            &path,
            f,
            group,
            Add(&[("Title", "Original"), ("Password", "value")]),
        )?;
        vault::modify(&path, f, count, Clone("Copy"))?;
        vault::modify(
            &path,
            f,
            count,
            Edit(&[("Title", "Updated"), ("Notes", "note")]),
        )?;
        let data = fs::read(&path)?;
        assert_eq!(&data[..12], &original[..12]);
        let mut verified = false;
        vault::visit(&data, f, |entry| {
            if entry.field("Title") == "Copy" {
                assert_eq!(entry.field("Password"), "value");
                verified = true;
            }
            Ok(())
        })?;
        assert!(verified);
        vault::modify(&path, f, count, Remove)?;
        vault::modify(&path, f, group, GroupRemove)?;
        assert_eq!(vault::inspect(&fs::read(&path)?, f)?, start);
        let mut next = pw("new");
        let key = f.rqkey.clone();
        vault::change_key(&path, f, &mut next)?;
        assert_eq!(next.rqkey, key);
        if let Some(key) = key {
            assert_eq!(fs::read(key)?, fs::read("tests/data/Login.rqkey")?);
        }
        let saved = fs::read(&path)?;
        assert!(vault::inspect(&saved, f).is_err());
        assert_eq!(vault::inspect(&saved, &mut next)?, start);
    }
    Ok(())
}

#[test]
fn import_repair() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("Imported");
    let mut new = pw("new");
    vault::import_file(
        include_bytes!("data/basic.kdb"),
        &pw("masterpw"),
        &mut new,
        &dest,
    )?;
    let data = fs::read(&dest)?;
    assert_eq!(new.rqkey, Some(vault::rqkey_path(&dest)));
    assert!(vault::is_indexed(&data));
    assert!(vault::inspect(&data, &mut new)?.attachments > 0);
    let fixed = dir.path().join("Fixed");
    vault::repair_copy(include_bytes!("data/bug392.kdbx"), &mut pw("test"), &fixed)?;
    vault::inspect(&fs::read(fixed)?, &mut pw("test"))?;
    Ok(())
}

#[test]
fn advanced_entries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, password) in [
        ("Login.rqdbx", "masterpw"),
        ("ProtectedStrings.kdbx", "masterpw"),
        ("Example.kdbx", "sample"),
    ] {
        let path = dir.path().join(name);
        fs::copy(format!("tests/data/{name}"), &path)?;
        let f = &mut pw(password);
        if name == "Login.rqdbx" {
            f.rqkey = Some("tests/data/Login.rqkey".into());
        }
        let index = vault::inspect(&fs::read(&path)?, f)?.entries;
        vault::modify(
            &path,
            f,
            0,
            Add(&[("Title", "test"), ("Password", "demo"), ("Extra", "old")]),
        )?;
        vault::modify(&path, f, index, Icon(12))?;
        vault::modify(&path, f, index, Attach("file & test", b"hello\0world"))?;
        let data = fs::read(&path)?;
        let d = vault::details(&data, f, index)?;
        assert_eq!(d.attachments, ["file & test"]);
        assert_eq!(d.icon, 12);
        assert_eq!(
            vault::attachment(&data, f, index, 0)?.as_slice(),
            b"hello\0world"
        );
        vault::modify(&path, f, index, Snapshot)?;
        vault::modify(&path, f, index, Edit(&[("Extra", "new")]))?;
        let d = vault::details(&fs::read(&path)?, f, index)?;
        assert_eq!(d.versions, 1);
        let preview = vault::history_preview(&fs::read(&path)?, f, index, 0)?;
        assert!(preview.contains("Changed · Extra\nold"));
        assert!(!preview.contains("demo"));
        assert!(vault::history_preview(&fs::read(&path)?, f, index, 1).is_err());
        vault::restore_fields(&path, f, index, 0)?;
        let mut found = false;
        vault::visit(&fs::read(&path)?, f, |entry| {
            if entry.field("Extra") == "old" {
                found = true;
            }
            Ok(())
        })?;
        assert!(found);
        vault::modify(&path, f, index, DropVersion(0))?;
        vault::modify(&path, f, index, Detach(0))?;
        vault::modify(&path, f, index, DropAttribute(2))?;
        let data = fs::read(&path)?;
        let d = vault::details(&data, f, index)?;
        assert_eq!(d.attributes, ["Title", "Password"]);
        assert_eq!(d.versions, 0);
        assert!(d.attachments.is_empty());
        assert!(vault::modify(&path, f, index, DropAttribute(1)).is_err());
        assert_eq!(fs::read(&path)?, data);
    }
    Ok(())
}

#[test]
fn indexed_entry_accepts_missing_standard_fields() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault");
    fs::copy("tests/data/Login.rqdbx", &path)?;
    let f = &mut pw("masterpw");
    f.rqkey = Some("tests/data/Login.rqkey".into());
    let password = vault::read_field_at(&path, f, 0, "Password")?;
    vault::edit_fields_at(
        &path,
        f,
        0,
        &[("Title", "A & B"), ("URL", "https://example.org")],
    )?;
    assert_eq!(*vault::read_field_at(&path, f, 0, "Title")?, "A & B");
    assert_eq!(
        *vault::read_field_at(&path, f, 0, "URL")?,
        "https://example.org"
    );
    assert_eq!(vault::read_field_at(&path, f, 0, "Password")?, password);
    Ok(())
}
