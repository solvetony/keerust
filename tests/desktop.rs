#![cfg(feature = "desktop")]
use anyhow::Result;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn sample_worker_roundtrip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("Personal");
    let call = |op: &str, index: usize, input: &str| -> Result<_> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keerust"))
            .args(["--desktop", "worker", op])
            .arg(&file)
            .arg(index.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
        Ok(child.wait_with_output()?)
    };
    let created = call("new", 0, "masterpw\n")?;
    assert!(created.status.success());
    assert_eq!(created.stdout, b"0\tNew Entry");
    let warning = String::from_utf8(created.stderr)?;
    assert!(warning.contains("Database: Personal\nRequired key: Personal.rqkey\n"));
    assert!(warning.contains("unrecoverable"));
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    assert!(dir.path().join("Personal.rqkey").is_file());
    let before = fs::read(&file)?;
    assert!(!call("new", 0, "masterpw\n")?.status.success());
    assert!(!call("save", 0, "masterpw\n")?.status.success());
    assert_eq!(fs::read(&file)?, before);
    let saved = call("save", 0, "masterpw\nEdited \u{2713}")?;
    assert!(saved.status.success());
    assert_eq!(saved.stdout, "Edited \u{2713}".as_bytes());
    let opened = call("open", 0, "masterpw\n")?;
    assert_eq!(opened.stdout, "0\tEdited \u{2713}".as_bytes());
    let mut after = fs::read(&file)?;
    assert_ne!(before, after);
    after[20] ^= 1;
    fs::write(&file, &after)?;
    assert!(!call("save", 0, "masterpw\nrejected")?.status.success());
    assert_eq!(fs::read(file)?, after);
    Ok(())
}

#[test]
fn absent_portal_denies_typing() -> Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_keerust"))
        .args(["--desktop", "portal"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()?;
    assert!(!result.status.success() && result.stdout.is_empty());
    Ok(())
}

#[test]
fn desktop_factors_and_entry_selection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("Synthetic");
    let key = dir.path().join("Synthetic.key");
    fs::write(&key, [5; 32])?;
    let call =
        |action: &str, i: usize, password: Option<&str>, file: bool, body: &str| -> Result<_> {
            let mut child = Command::new(env!("CARGO_BIN_EXE_keerust"))
                .args(["--desktop", "database", action])
                .arg(&database)
                .arg(i.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let input = format!(
                "{}\0{}\0{}\0\0{body}",
                if password.is_some() { 1 } else { 2 },
                password.unwrap_or_default(),
                if file { key.to_str().unwrap() } else { "" }
            );
            child.stdin.take().unwrap().write_all(input.as_bytes())?;
            Ok(child.wait_with_output()?)
        };
    let pass = Some("synthetic");
    let new = call("new", 0, pass, true, "")?;
    assert!(new.status.success(), "{:?}", new.stderr);
    assert!(
        new.stdout.starts_with(b"RQDBX 1.0\nname\t\t")
            && new.stdout.ends_with(b"group\tUm9vdA==\n")
    );
    assert!(!call("open", 0, pass, false, "")?.status.success());
    assert!(!call("open", 0, None, true, "")?.status.success());
    for title in ["First", "Second"] {
        let result = call(
            "add",
            0,
            pass,
            true,
            &format!("{title}\0user\0test-secret\0url\0notes"),
        )?;
        assert!(
            result.status.success(),
            "{:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("test-secret"));
    }
    let edited = call(
        "edit",
        1,
        pass,
        true,
        "\x07Changed\0updated\0new-secret\0\0",
    )?;
    assert!(
        edited.status.success(),
        "{:?}",
        String::from_utf8_lossy(&edited.stderr)
    );
    assert!(
        call("attribute", 1, pass, true, "Private\0attribute-value")?
            .status
            .success()
    );
    let summary = call("summary", 1, pass, true, "")?;
    assert!(summary.status.success());
    assert_eq!(summary.stdout, b"Changed\0updated\0url\0notes");
    let username = call("copy", 1, pass, true, "UserName")?;
    assert!(username.status.success());
    assert_eq!(username.stdout, b"updated");
    use base64::prelude::*;
    let fingerprint = BASE64_STANDARD.encode(keerust::keys::hash(&fs::read(&database)?));
    for (query, mask) in [
        ("ROOT changed UPDATED url notes", 2u8),
        ("test-secret", 0),
        ("attribute-value", 0),
        ("url notes", 3),
    ] {
        let result = call("search", 2, pass, true, &format!("{fingerprint}\0{query}"))?;
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(BASE64_STANDARD.decode(result.stdout)?, [mask]);
    }
    assert!(
        !call("search", 2, pass, true, "stale\0notes")?
            .status
            .success()
    );
    assert!(call("snapshot", 1, pass, true, "")?.status.success());
    let history = call("preview", 1, pass, true, "0")?;
    assert!(history.status.success());
    let preview = String::from_utf8(history.stdout)?;
    assert!(preview.contains("updated") && preview.contains("attribute-value"));
    assert!(!preview.contains("new-secret"));
    let metadata = call("details", 1, pass, true, "")?;
    assert!(metadata.status.success());
    let metadata = String::from_utf8(metadata.stdout)?;
    assert!(metadata.contains("aUHJpdmF0ZQ==") && !metadata.contains("attribute-value"));
    assert_eq!(
        call("attribute-copy", 1, pass, true, "Private")?.stdout,
        b"attribute-value"
    );
    let mut factors = keerust::keys::Factors {
        password: pass,
        file: Some(&[5; 32]),
        rqkey: Some(keerust::vault::rqkey_path(&database)),
        token: None,
    };
    assert_eq!(
        keerust::vault::read_field_at(&database, &mut factors, 1, "Password")?.as_str(),
        "new-secret"
    );
    assert_eq!(
        keerust::vault::read_field_at(&database, &mut factors, 0, "Password")?.as_str(),
        "test-secret"
    );
    let list = String::from_utf8(edited.stdout)?;
    assert!(
        list.contains("Rmlyc3Q=") && list.contains("Q2hhbmdlZA=="),
        "{list}"
    );
    assert_eq!(
        call("copy", 1, pass, true, "Password")?.stdout,
        b"new-secret"
    );
    assert!(call("clone", 1, pass, true, "Copy")?.status.success());
    assert_eq!(
        call("copy", 2, pass, true, "Password")?.stdout,
        b"new-secret"
    );
    assert!(call("delete", 2, pass, true, "")?.status.success());
    let deleted = call("delete", 1, pass, true, "")?;
    assert!(deleted.status.success());
    assert_eq!(String::from_utf8(deleted.stdout)?.lines().count(), 4);
    fs::remove_file(&database)?;
    fs::remove_file(keerust::vault::rqkey_path(&database))?;
    assert!(call("new", 0, None, true, "")?.status.success());
    assert!(call("open", 0, None, true, "")?.status.success());
    Ok(())
}

#[test]
fn desktop_opens_original_and_modern_fixtures() -> Result<()> {
    for (name, pass) in [("ProtectedStrings", "masterpw"), ("Example", "sample")] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keerust"))
            .args([
                "--desktop",
                "database",
                "open",
                &format!("tests/data/{name}.kdbx"),
                "0",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("1\0{pass}\0\0\0").as_bytes())?;
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8(output.stdout)?.lines().count() > 1);
    }
    Ok(())
}

#[test]
fn worker_checks_parent_before_processing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("Login.rqdbx");
    fs::copy("tests/data/Login.rqdbx", &database)?;
    for (parent, valid) in [(std::process::id(), true), (0, false)] {
        let mut worker = Command::new(env!("CARGO_BIN_EXE_keerust"))
            .args(["--desktop", "database", "open"])
            .arg(&database)
            .arg("0")
            .env("KEERUST_PARENT_PID", parent.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if valid {
            worker
                .stdin
                .take()
                .unwrap()
                .write_all(b"rqkey\0tests/data/Login.rqkey\x001\0masterpw\0\0\0")?;
        }
        let output = worker.wait_with_output()?;
        assert_eq!(output.status.success(), valid);
        if !valid {
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8(output.stderr)?.contains("Worker parent unavailable"));
        }
    }
    Ok(())
}

#[test]
fn upgrade_creates_separate_verified_copy() -> Result<()> {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use keerust::{keys::Factors, vault};
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir()?;
    let source = dir.path().join("Source");
    let dest = dir.path().join("Upgraded");
    let original = include_bytes!("data/Format400.kdbx");
    fs::write(&source, original)?;
    let run = |password: &str| -> Result<_> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keerust"))
            .args(["--desktop", "database", "upgrade"])
            .arg(&source)
            .arg("0")
            .env("KEERUST_PARENT_PID", std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let encoded = BASE64_STANDARD.encode(dest.as_os_str().as_bytes());
        write!(child.stdin.take().unwrap(), "1\0{password}\0\0\0{encoded}")?;
        Ok(child.wait_with_output()?)
    };
    assert!(!run("wrong")?.status.success());
    assert!(!dest.exists());
    let result = run("t")?;
    assert!(result.status.success(), "{:?}", result.stderr);
    let upgraded = fs::read(&dest)?;
    assert!(dir.path().join("Upgraded.rqkey").is_file());
    assert!(vault::is_indexed(&upgraded));
    let mut factors = Factors {
        password: Some("t"),
        rqkey: Some(vault::rqkey_path(&dest)),
        ..Default::default()
    };
    assert_eq!(
        vault::inspect(&upgraded, &mut factors)?,
        vault::inspect(original, &mut factors)?
    );
    assert!(!run("t")?.status.success());
    assert_eq!(fs::read(&dest)?, upgraded);
    assert_eq!(fs::read(&source)?, original);
    Ok(())
}

#[test]
fn session_open_roundtrip() -> Result<()> {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("Personal");
    let mut create = Command::new(env!("CARGO_BIN_EXE_keerust"))
        .args(["--desktop", "database", "new"])
        .arg(&file)
        .arg("0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    create
        .stdin
        .take()
        .unwrap()
        .write_all(b"1\0masterpw\0\0\0")?;
    let created = create.wait_with_output()?;
    assert!(created.status.success(), "create: {:?}", created.stderr);

    let mut session = Command::new(env!("CARGO_BIN_EXE_keerust"))
        .args(["--desktop", "session"])
        .arg(&file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    fn frame(out: &mut impl Write, data: &[u8]) -> Result<()> {
        out.write_all(&(data.len() as u32).to_le_bytes())?;
        out.write_all(data)?;
        Ok(())
    }
    {
        let stdin = session.stdin.as_mut().unwrap();
        frame(stdin, b"1\0masterpw\0\0\0")?;
        stdin.flush()?;
    }
    let out = session.stdout.as_mut().unwrap();
    let mut len = [0u8; 4];
    out.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    let mut ready = vec![0u8; n];
    out.read_exact(&mut ready)?;
    assert_eq!(ready, b"ok");
    {
        let stdin = session.stdin.as_mut().unwrap();
        frame(stdin, b"open\x000\x00")?;
        stdin.flush()?;
    }
    out.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    let mut body = vec![0u8; n];
    out.read_exact(&mut body)?;
    let text = String::from_utf8(body)?;
    assert!(text.starts_with("RQDBX"), "body={text:?}");
    let stdin = session.stdin.as_mut().unwrap();
    frame(stdin, b"open\x000\x00")?;
    out.read_exact(&mut len)?;
    let mut second = vec![0; u32::from_le_bytes(len) as usize];
    out.read_exact(&mut second)?;
    assert_eq!(text.as_bytes(), second);

    stdin.write_all(&{
        let mut request = b"group-add\x000\x00GPG Keys".to_vec();
        request.splice(0..0, (request.len() as u32).to_le_bytes());
        request
    })?;
    stdin.flush()?;
    let mut poll = [rustix::event::PollFd::new(
        out,
        rustix::event::PollFlags::IN,
    )];
    let start = std::time::Instant::now();
    while rustix::event::poll(&mut poll, Some(&rustix::event::Timespec::default()))? == 0 {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "save did not finish"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    out.read_exact(&mut len)?;
    let mut saved = vec![0; u32::from_le_bytes(len) as usize];
    out.read_exact(&mut saved)?;
    assert_ne!(saved.first(), Some(&0xff), "save failed");
    assert!(String::from_utf8(saved)?.contains("group\tUm9vdC9HUEcgS2V5cw=="));
    drop(session.stdin.take());
    assert!(session.wait()?.success());
    Ok(())
}

#[test]
fn shared_autotype_waits_for_each_symbol() -> Result<()> {
    use std::io::Read;
    let mut worker = Command::new(env!("CARGO_BIN_EXE_keerust"))
        .args(["--desktop", "session", "tests/data/Login.kdbx"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = worker.stdin.take().unwrap();
    let mut output = worker.stdout.take().unwrap();
    let mut read = || -> Result<Vec<u8>> {
        let mut len = [0; 4];
        output.read_exact(&mut len)?;
        let mut bytes = vec![0; u32::from_le_bytes(len) as usize];
        output.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    for command in [
        b"1\0masterpw\0\0\0".as_slice(),
        b"type-shared\x001\x00{USERNAME}{TAB}{PASSWORD}",
    ] {
        input.write_all(&u32::try_from(command.len())?.to_le_bytes())?;
        input.write_all(command)?;
    }
    assert_eq!(read()?, b"ok");
    for expected in [
        84u32, 233, 115, 116, 0x0101f511, 0xff09, 0x01005408, 0x0101f642,
    ] {
        let frame = read()?;
        assert_eq!(frame[0], 0xfd);
        assert_eq!(&frame[1..], expected.to_le_bytes());
        input.write_all(&[1])?;
    }
    assert!(read()?.is_empty());
    drop(input);
    assert!(worker.wait()?.success());
    Ok(())
}

#[test]
fn intent_settings_worker_reports_progress_and_hosts() -> Result<()> {
    use std::io::Read;
    let mut child = Command::new(env!("CARGO_BIN_EXE_keerust"))
        .args([
            "--desktop",
            "intent-read",
            "tests/data/intentaiops-ssh.json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let password = b"sample vault password";
    input.write_all(&u32::try_from(password.len())?.to_le_bytes())?;
    input.write_all(password)?;

    let mut output = child.stdout.take().unwrap();
    let mut updates = Vec::new();
    loop {
        let mut length = [0; 4];
        output.read_exact(&mut length)?;
        let mut frame = vec![0; u32::from_le_bytes(length) as usize];
        output.read_exact(&mut frame)?;
        match frame.as_slice() {
            [0xfe, percent] => updates.push(*percent),
            _ => {
                let hosts: serde_json::Value = serde_json::from_slice(&frame)?;
                assert_eq!(hosts, serde_json::json!(["fixture\n127.0.0.1"]));
                break;
            }
        }
    }
    assert_eq!(updates, [15, 75, 99]);
    input.write_all(&1u32.to_le_bytes())?;
    input.write_all(b"0")?;
    drop(input);
    let mut length = [0; 4];
    output.read_exact(&mut length)?;
    let mut response = vec![0; u32::from_le_bytes(length) as usize];
    output.read_exact(&mut response)?;
    let host: serde_json::Value = serde_json::from_slice(&response)?;
    assert_eq!(host["sshCredential"], "sample SSH password");
    assert!(child.wait()?.success());
    Ok(())
}
