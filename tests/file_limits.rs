use keerust::{keys::Factors, vault::*};

#[test]
fn oversized_save_rolls_back() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("Vault");
    let mut factors = Factors {
        password: Some("sample"),
        ..Default::default()
    };
    let mut limits = DEFAULT_LIMITS;
    limits[0] = 1;
    set_file_limits(limits)?;
    create_rqdbx(&mut factors, &path, Memory::MiB64)?;
    let original = read_database(&path)?;
    let notes = "a".repeat(760_000);
    let fields = [("Title", "Test"), ("Notes", notes.as_str())];
    let error = add_entry_at(&path, &mut factors, &fields).unwrap_err();
    assert!(error.to_string().contains("1 MB file limit"), "{error}");
    assert_eq!(read_database(&path)?, original);
    limits[0] = 2;
    set_file_limits(limits)?;
    add_entry_at(&path, &mut factors, &fields)?;
    assert_eq!(inspect(&read_database(&path)?, &mut factors)?.entries, 1);
    limits[0] = 1;
    set_file_limits(limits)?;
    assert!(read_database(&path).is_err());
    Ok(())
}
