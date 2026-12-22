use super::*;
use vault::{DEFAULT_LIMITS, FileLimits, MAX_MB};

pub fn path() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .context("Missing configuration directory")?;
    Ok(dir.join("keerust/file-limits-mb"))
}

pub fn load(path: &Path) -> Result<FileLimits> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(DEFAULT_LIMITS),
        Err(e) => return Err(e.into()),
    };
    let mut text = String::new();
    file.take(256).read_to_string(&mut text)?;
    let mut values = text.split_whitespace();
    let mut limits = DEFAULT_LIMITS;
    for limit in &mut limits {
        *limit = values
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|v| (1..=MAX_MB).contains(v))
            .context("Invalid database file limit")?;
    }
    ensure!(
        text.len() < 256 && values.next().is_none(),
        "Invalid file limits"
    );
    Ok(limits)
}

pub fn save(path: &Path, limits: FileLimits) -> Result<()> {
    let dir = path.parent().context("Missing configuration directory")?;
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    for limit in limits {
        writeln!(tmp, "{limit}")?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(test)]
#[test]
fn persisted_limits() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("keerust/file-limits-mb");
    assert_eq!(load(&path)?, DEFAULT_LIMITS);
    let limits = [1, 40, 50, 75, 100, 125, MAX_MB];
    save(&path, limits)?;
    assert_eq!(load(&path)?, limits);
    std::fs::write(&path, "0 1 2 3 4 5 6")?;
    assert!(load(&path).is_err());
    Ok(())
}
