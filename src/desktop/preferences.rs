use super::*;

fn apply(text: &str, settings: &mut Settings) -> Result<()> {
    let mut section = "";
    let (mut toolbar, mut timeout, mut idle) = (None, None, None);
    let mut clear = true;
    let mut lock = false;
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            section = name;
        } else if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            match (section, key.trim()) {
                ("General", "AutoTypeInitialTab") => settings.autotype_tab = value == "true",
                ("General", "SearchOnEnter") => settings.search_enter = value == "true",
                ("General", "HideIntentAIOps") => settings.hide_intentaiops = value == "true",
                ("General", "HideGpgMaster") => settings.hide_gpg_master = value == "true",
                ("General", "HideRqkeyHide") => settings.hide_rqkey_hide = value == "true",
                ("General", "GpgLimitMB") => {
                    if let Ok(n @ 1..=vault::MAX_MB) = value.parse() {
                        settings.gpg_limit_mb = n;
                    }
                }
                ("General", "KeyDelay") => {
                    if let Ok(n @ 0..=250) = value.parse() {
                        settings.key_delay = n;
                    }
                }
                ("General", "BackupUpgrade") => settings.backup_upgrade = value == "true",
                ("General", "ShowGroupColumn") => settings.show_group = value != "false",
                ("security", "LockOnRemoval") => settings.lock_on_removal = value == "true",
                ("security", "SessionMinutes") => {
                    if let Ok(n @ 0..=1440) = value.parse() {
                        settings.session_minutes = n;
                    }
                }
                ("security", "RevealSeconds") => {
                    if let Ok(n @ 1..=120) = value.parse() {
                        settings.reveal_seconds = n;
                    }
                }
                ("General", "ShowToolbar") => toolbar = value.parse::<bool>().ok(),
                ("security", "clearclipboard") => clear = value == "true",
                ("security", "lockdatabaseidle") => lock = value == "true",
                ("security", "clearclipboardtimeout") => {
                    timeout = value.parse::<u32>().ok().filter(|n| (1..=300).contains(n))
                }
                ("security", "lockdatabaseidlesec") => {
                    idle = value.parse::<u32>().ok().filter(|n| (5..=3600).contains(n))
                }
                _ => {}
            }
        }
    }
    ensure!(
        toolbar.is_some() || (clear && timeout.is_some()) || (lock && idle.is_some()),
        "No supported preferences found."
    );
    if let Some(show) = toolbar {
        settings.toolbar = show;
    }
    if clear && let Some(n) = timeout {
        settings.timeout = n;
    }
    if lock && let Some(n) = idle {
        settings.idle = n;
    }
    Ok(())
}

fn read(path: &Path, settings: &mut Settings) -> Result<()> {
    let file = std::fs::File::open(path)?;
    ensure!(file.metadata()?.is_file(), "Select a settings file");
    let mut text = Zeroizing::new(String::new());
    file.take(262145).read_to_string(&mut text)?;
    ensure!(text.len() <= 262144, "Settings file too large");
    apply(&text, settings)
}

pub(super) fn save_width(path: &Path, width: i32) -> Result<()> {
    let dir = path.parent().context("Missing configuration directory")?;
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(file, "{}", width.clamp(112, 1600))?;
    file.persist(path)?;
    Ok(())
}

pub(super) fn save(path: &Path, settings: &Settings) -> Result<()> {
    let dir = path.parent().context("Missing configuration directory")?;
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(
        tmp,
        "[General]\nShowToolbar={}\nSearchOnEnter={}\nAutoTypeInitialTab={}\nHideIntentAIOps={}\nHideGpgMaster={}\nHideRqkeyHide={}\nGpgLimitMB={}\nShowGroupColumn={}\nBackupUpgrade={}\nKeyDelay={}\n[security]\nLockOnRemoval={}\nSessionMinutes={}\nRevealSeconds={}\nclearclipboardtimeout={}\nlockdatabaseidle=true\nlockdatabaseidlesec={}",
        settings.toolbar,
        settings.search_enter,
        settings.autotype_tab,
        settings.hide_intentaiops,
        settings.hide_gpg_master,
        settings.hide_rqkey_hide,
        settings.gpg_limit_mb,
        settings.show_group,
        settings.backup_upgrade,
        settings.key_delay,
        settings.lock_on_removal,
        settings.session_minutes,
        settings.reveal_seconds,
        settings.timeout,
        settings.idle
    )?;
    tmp.persist(path)?;
    Ok(())
}

pub(super) fn import(settings: &mut Settings) -> Result<()> {
    if let Some(path) = gtk::file(
        false,
        c"Import KeePassX settings (keepassx2.ini)",
        c"keepassx2.ini",
    )? {
        if let Err(e) = read(&path, settings) {
            gtk::info("Import settings", &e.to_string())?;
        } else {
            gtk::info(
                "KeePassX settings",
                &format!(
                    "Toolbar shown: {}\nClear clipboard after {} seconds\nLock after {} seconds of inactivity",
                    settings.toolbar, settings.timeout, settings.idle
                ),
            )?;
        }
    }
    Ok(())
}

pub(super) fn load(path: &Path, settings: &mut Settings) -> Result<()> {
    if path.try_exists()? {
        return read(path, settings);
    }
    if gtk::confirm(
        "Import KeePassX toolbar, clipboard and idle-lock preferences?\nSelect ~/.config/keepassx/keepassx2.ini (Ctrl+H shows hidden folders).\nNo recent databases or key files will be imported. You can also import later from Tools.",
        "Choose settings…",
    )? {
        import(settings)?;
    }
    save(path, settings)
}

#[cfg(test)]
#[test]
fn import_only_supported_settings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("preferences");
    let mut settings = Settings::default();
    apply(
        "[General]\nShowToolbar=false\nLastDatabase=private\n[security]\nclearclipboardtimeout=20\nlockdatabaseidle=true\nlockdatabaseidlesec=60\npasswordscleartext=true",
        &mut settings,
    )?;
    settings.search_enter = true;
    assert_eq!(settings.gpg_limit_mb, 100);
    settings.gpg_limit_mb = 200;
    settings.key_delay = 23;
    settings.session_minutes = 20;
    settings.reveal_seconds = 12;
    settings.autotype_tab = true;
    assert!(!settings.hide_intentaiops && !settings.hide_gpg_master);
    assert!(!settings.hide_rqkey_hide);
    settings.hide_intentaiops = true;
    save(&path, &settings)?;
    assert!(!std::fs::read_to_string(&path)?.contains("private"));
    let mut restored = Settings::default();
    load(&path, &mut restored)?;
    assert!(!restored.toolbar);
    assert!(restored.search_enter);
    assert_eq!(restored.gpg_limit_mb, 200);
    apply(
        "[General]\nShowToolbar=false\nGpgLimitMB=0\nGpgLimitMB=257",
        &mut restored,
    )?;
    assert_eq!(restored.gpg_limit_mb, 200);
    assert_eq!(
        (
            restored.key_delay,
            restored.session_minutes,
            restored.reveal_seconds
        ),
        (23, 20, 12)
    );
    assert!(restored.autotype_tab);
    assert!(restored.hide_intentaiops && !restored.hide_gpg_master);
    assert!(!restored.hide_rqkey_hide);
    restored.hide_intentaiops = false;
    restored.hide_gpg_master = true;
    restored.hide_rqkey_hide = true;
    save(&path, &restored)?;
    load(&path, &mut settings)?;
    assert!(!settings.hide_intentaiops && settings.hide_gpg_master);
    assert!(settings.hide_rqkey_hide);
    assert_eq!((restored.timeout, restored.idle), (20, 60));
    assert!(apply("[security]\nclearclipboard=false\nclearclipboardtimeout=300\nlockdatabaseidle=false\nlockdatabaseidlesec=0",&mut restored).is_err());
    assert_eq!((restored.timeout, restored.idle), (20, 60));
    Ok(())
}
