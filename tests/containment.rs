use anyhow::Result;
use keerust::typing::{Keyboard, Target};
struct Sink(usize);
impl Keyboard for Sink {
    fn check(&self) -> Result<()> {
        Ok(())
    }
    fn supports(&self, _: char) -> bool {
        true
    }
    fn shift(&mut self, _: bool) {}
    fn symbol(&mut self, _: char) -> Result<()> {
        self.0 += 1;
        Ok(())
    }
    fn key(&mut self, key: &str) -> Result<()> {
        assert_eq!(key, "enter");
        assert_eq!(self.0, 17);
        println!("SENT");
        Ok(())
    }
    fn delay(&mut self, _: u16) {}
}

use keerust::{keys::Factors, session::*, ui::Window, vault};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
#[test]
fn child_process() -> Result<()> {
    let Ok(role) = std::env::var("KEERUST_CHILD") else {
        return Ok(());
    };
    let mut input = std::io::stdin().lock();
    let mut b = [0];
    input.read_exact(&mut b)?;
    assert_eq!(b[0], 1);
    if role == "ui" {
        let html = Window::sample().render();
        assert!(!html.contains("ProtectedPassword"));
    } else {
        let data = include_bytes!("data/ProtectedStrings.kdbx");
        let mut f = Factors {
            password: Some("masterpw"),
            ..Default::default()
        };
        vault::visit(data, &mut f, |e| {
            if e.field("Title") == "Sample Entry" {
                assert_eq!(e.field("Password").chars().count(), 17);
                println!("PENDING");
                std::io::stdout().flush()?;
                input.read_exact(&mut b)?;
                if b[0] == 2 {
                    Target {
                        password: e.field("Password"),
                        ..Default::default()
                    }
                    .perform("{PASSWORD}{ENTER}", &mut Sink(0))?;
                }
            }
            Ok(())
        })?;
        return Ok(());
    }
    println!("READY");
    std::io::stdout().flush()?;
    input.read_exact(&mut b)?;
    Ok(())
}
fn child(role: &str) -> Result<std::process::Child> {
    Ok(Command::new(std::env::current_exe()?)
        .args(["--exact", "child_process", "--nocapture"])
        .env("KEERUST_CHILD", role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}
fn ready(child: &mut std::process::Child, expected: &str) -> Result<()> {
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        assert!(!line.contains("ProtectedPassword"));
        if line.contains(expected) {
            child.stdout = Some(reader.into_inner());
            return Ok(());
        }
        line.clear();
    }
    anyhow::bail!("child failed before registration")
}
#[test]
fn incidents() -> Result<()> {
    for event in [
        Incident::MemoryRead,
        Incident::UnauthorizedChannel,
        Incident::MonitorLost,
        Incident::RegistrationFailed,
        Incident::Stale,
    ] {
        let mut ui = child("ui")?;
        let mut worker = child("worker")?;
        let mut session = Session::new(&mut ui, &mut worker);
        if event != Incident::RegistrationFailed {
            session.register(7, true, true)?;
            session.authorize(7)?;
            let (ui, worker) = session.children();
            ready(ui, "READY")?;
            ready(worker, "PENDING")?;
        }
        let start = Instant::now();
        match event {
            Incident::Stale => assert!(session.authorize(6).is_err()),
            Incident::RegistrationFailed => assert!(session.register(7, false, true).is_err()),
            Incident::UnauthorizedChannel => assert!(session.control(7, 255).is_err()),
            _ => session.stop(event)?,
        }
        assert_eq!(session.reason(), Some(event));
        assert!(session.authorize(7).is_err());
        assert!(session.control(7, 2).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(session);
        for p in [ui, worker] {
            let out = p.wait_with_output()?;
            assert!(!out.status.success());
            for bytes in [out.stdout, out.stderr] {
                let s = String::from_utf8_lossy(&bytes);
                assert!(
                    !s.contains("SENT")
                        && !s.contains("ProtectedPassword")
                        && !s.contains("masterpw")
                );
            }
        }
    }
    Ok(())
}
#[test]
fn production_denies_external_requests() {
    let mut attempts = vec![];
    for request in [Request::Unlock, Request::Url, Request::Network] {
        assert!(request.run(|| attempts.push(request)).is_err());
    }
    assert!(attempts.is_empty());
}
#[test]
fn one_operation_per_worker() -> Result<()> {
    let mut ui = child("ui")?;
    let mut worker = child("worker")?;
    let mut session = Session::new(&mut ui, &mut worker);
    session.register(11, true, true)?;
    session.authorize(11)?;
    let (u, w) = session.children();
    ready(u, "READY")?;
    ready(w, "PENDING")?;
    session.control(11, 2)?;
    let (_, w) = session.children();
    ready(w, "SENT")?;
    assert!(w.wait()?.success());
    assert!(session.authorize(11).is_err());
    Ok(())
}
