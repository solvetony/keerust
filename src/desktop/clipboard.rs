use anyhow::{Context, Result, ensure};
use std::{
    cell::{Cell, RefCell},
    ffi::{c_char, c_void},
    io::{Read, Write},
    process::{Child, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Ptr = *mut c_void;
#[repr(C)]
struct Target {
    name: *const c_char,
    flags: u32,
    info: u32,
}

#[link(name = "libgdk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gdk_atom_intern_static_string(name: *const c_char) -> Ptr;
    fn gtk_selection_data_set(data: Ptr, atom: Ptr, format: i32, bytes: *const u8, len: i32);
    fn gtk_clipboard_get(atom: Ptr) -> Ptr;
    fn gtk_clipboard_set_with_data(
        board: Ptr,
        targets: *const Target,
        n: u32,
        get: unsafe extern "C" fn(Ptr, Ptr, u32, Ptr),
        lost: unsafe extern "C" fn(Ptr, Ptr),
        data: Ptr,
    ) -> i32;
    fn gtk_selection_data_get_target(data: Ptr) -> Ptr;
    fn gtk_selection_data_set_text(data: Ptr, text: *const c_char, len: i32) -> i32;
    fn gtk_clipboard_clear(board: Ptr);
    fn g_timeout_add(interval: u32, callback: unsafe extern "C" fn(Ptr) -> i32, data: Ptr) -> u32;
    fn g_source_remove(id: u32) -> i32;
}
unsafe extern "C" {
    fn kr_indicator() -> i32;
    fn kr_clip_wait() -> i32;
    fn kr_clip_open(shared: i32) -> i32;
    fn kr_clip_run(bytes: *const u8, len: usize, seconds: u32) -> i32;
    fn kr_close();
}
thread_local! {
 static TIMER:Cell<u32>=const{Cell::new(0)};
 static END:Cell<Option<Instant>>=const{Cell::new(None)};
 static CHILD:RefCell<Option<(Child,bool)>>=const{RefCell::new(None)};
}
#[derive(Clone, Copy)]
pub enum Indicator {
    Absent,
    Running,
    Inactive,
    Unknown,
}
impl Indicator {
    pub fn label(self) -> &'static str {
        match self {
            Self::Absent => "Clipboard Indicator • Not installed",
            Self::Running => "Clipboard Indicator • Running",
            Self::Inactive => "Clipboard Indicator • Installed, inactive",
            Self::Unknown => "Clipboard Indicator • Status unavailable",
        }
    }
}
pub fn indicator() -> Indicator {
    // SAFETY: The query owns its D-Bus connection and returns a scalar.
    match unsafe { kr_indicator() } {
        0 => Indicator::Absent,
        1 => Indicator::Running,
        2 => Indicator::Inactive,
        _ => Indicator::Unknown,
    }
}
pub fn guarded(bytes: Zeroizing<Vec<u8>>, settings: &super::Settings) -> Result<()> {
    copy(bytes, settings.timeout)
}

fn spawn(mode: &str) -> Result<Child> {
    Ok(super::worker_command()?
        .args(["--desktop", mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?)
}

fn acknowledge(child: &mut Child) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let out = child
        .stdout
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("clipboard pipe"))?;
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    if poll(&mut [PollFd::new(out, PollFlags::IN)], Some(&timeout))? == 0 {
        super::gtk::await_output(
            out,
            "Waiting for desktop access…",
            "Desktop request cancelled",
        )?;
    }
    let mut ready = [0];
    out.read_exact(&mut ready)?;
    ensure!(ready == *b"1", "desktop session unavailable");
    Ok(())
}

fn live() -> Option<(Child, bool)> {
    let mut existing = CHILD.take()?;
    matches!(existing.0.try_wait(), Ok(None)).then_some(existing)
}

pub(super) fn shared() -> bool {
    let existing = live();
    let active = existing.as_ref().is_some_and(|(_, shared)| *shared);
    CHILD.set(existing);
    active
}

pub(super) fn request() -> Result<()> {
    clear();
    let mut child = spawn("permissions")?;
    if let Err(error) = acknowledge(&mut child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    CHILD.set(Some((child, true)));
    Ok(())
}

pub(super) fn saved() -> bool {
    super::limits::path().is_ok_and(|p| p.with_file_name("desktop-restore").is_file())
}

pub(super) fn restore() -> Result<()> {
    if automatic() && !shared() && saved() {
        request().context(
            "Could not restore desktop access. Request access in Settings → Permissions.",
        )?;
    }
    Ok(())
}

pub(super) fn startup() -> Result<()> {
    let path = super::limits::path()?.with_file_name("permissions-setup");
    if path.exists() && !saved() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if !path.exists() {
        std::fs::File::create_new(path)?;
    }
    request()
}

pub(super) fn automatic() -> bool {
    super::limits::path().is_ok_and(|p| !p.with_file_name("permissions-disabled").exists())
}

pub(super) fn enable() -> Result<()> {
    let path = super::limits::path()?.with_file_name("permissions-disabled");
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let result = request();
    super::yubikey::monitor();
    result
}

pub(super) fn reset() -> Result<()> {
    clear();
    super::yubikey::stop();
    let path = super::limits::path()?.with_file_name("permissions-disabled");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if !path.exists() {
        std::fs::File::create_new(path)?;
    }
    for name in ["desktop-restore", "clipboard-restore", "keyboard-restore"] {
        let file = super::limits::path()?.with_file_name(name);
        if let Err(e) = std::fs::remove_file(file)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
    }
    Ok(())
}

pub(super) fn tap(key: &[u8]) -> Result<()> {
    CHILD.with_borrow_mut(|slot| {
        let Some((child, true)) = slot else {
            anyhow::bail!("Desktop session closed")
        };
        let mut command = Zeroizing::new([0u8; 5]);
        command[0] = b'K';
        command[1..].copy_from_slice(key);
        child
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Desktop pipe closed"))?
            .write_all(&*command)?;
        let mut ack = [0];
        child
            .stdout
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Desktop pipe closed"))?
            .read_exact(&mut ack)?;
        ensure!(ack == *b"1", "Desktop input refused");
        Ok(())
    })
}

pub(super) fn portal_copy(bytes: Zeroizing<Vec<u8>>, seconds: u32) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 4096 && !bytes.contains(&0),
        "Portal copy requires 1–4096 bytes"
    );
    restore()?;
    let existing = live();
    clear();
    let (mut child, shared) = match existing {
        Some(pair) => pair,
        None => (spawn("clipboard")?, false),
    };
    let start = || -> Result<()> {
        let pipe = child
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("clipboard pipe"))?;
        if shared {
            pipe.write_all(b"C")?;
        }
        pipe.write_all(&seconds.to_le_bytes())?;
        pipe.write_all(&(bytes.len() as u32).to_le_bytes())?;
        pipe.write_all(&bytes)?;
        drop(bytes);
        acknowledge(&mut child)?;
        Ok(())
    };

    if let Err(error) = start() {
        drop(child.stdin.take());
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.context("Clipboard portal unavailable or denied"));
    }
    CHILD.set(Some((child, shared)));
    END.set(Some(Instant::now() + Duration::from_secs(seconds.into())));
    Ok(())
}
pub fn worker(shared: bool) -> Result<()> {
    use std::os::fd::AsFd;
    let mut input = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    // SAFETY: This single-threaded helper exclusively owns the portal session.
    unsafe {
        let mut opened = shared;
        let result = (|| -> Result<()> {
            if shared {
                ensure!(kr_clip_open(1) != 0, "Desktop access unavailable");
                if kr_clip_wait() == 0 {
                    return Ok(());
                }
            }
            loop {
                let mut buf = [0; 4];
                input.read_exact(&mut buf)?;
                let seconds = u32::from_le_bytes(buf);
                input.read_exact(&mut buf)?;
                let len = u32::from_le_bytes(buf) as usize;
                ensure!(
                    (1..=300).contains(&seconds) && (1..=4096).contains(&len),
                    "invalid clipboard request"
                );
                let mut bytes = Zeroizing::new(vec![0; len]);
                input.read_exact(&mut bytes)?;
                std::str::from_utf8(&bytes)?;
                if !opened {
                    ensure!(kr_clip_open(0) != 0, "Clipboard portal unavailable");
                    opened = true;
                }
                let ok = kr_clip_run(bytes.as_ptr(), len, seconds);
                drop(bytes);
                ensure!(ok != 0, "Clipboard portal unavailable");
                if kr_clip_wait() == 0 {
                    return Ok(());
                }
            }
        })();
        kr_close();
        result
    }
}
pub fn remaining() -> Option<u64> {
    let end = END.get()?;
    if CHILD.with_borrow_mut(|child| {
        child
            .as_mut()
            .is_some_and(|(c, _)| matches!(c.try_wait(), Ok(Some(_))))
    }) {
        CHILD.set(None);
        END.set(None);
        return None;
    }
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        if CHILD.with_borrow(Option::is_some) {
            END.set(None);
        } else {
            clear();
        }
        return None;
    }
    Some((left.as_millis() as u64).div_ceil(1000))
}

unsafe extern "C" fn provide(_: Ptr, selection: Ptr, info: u32, data: Ptr) {
    // SAFETY: GTK owns this bounded UTF-8 buffer until the clear callback.
    unsafe {
        if END.get().is_none_or(|end| Instant::now() >= end) {
            return;
        }
        if info == 1 {
            gtk_selection_data_set(
                selection,
                gdk_atom_intern_static_string(c"x-kde-passwordManagerHint".as_ptr()),
                8,
                b"secret".as_ptr(),
                6,
            );
            return;
        }
        let bytes = &*data.cast::<Zeroizing<Vec<u8>>>();
        let len = (bytes.len() - 1) as i32;
        if gtk_selection_data_set_text(selection, bytes.as_ptr().cast(), len) == 0 {
            gtk_selection_data_set(
                selection,
                gtk_selection_data_get_target(selection),
                8,
                bytes.as_ptr(),
                len,
            );
        }
    }
}
unsafe extern "C" fn lost(_: Ptr, data: Ptr) {
    // SAFETY: GTK releases each registered buffer once, including on external ownership changes.
    unsafe {
        END.set(None);
        let timer = TIMER.replace(0);
        if timer != 0 {
            g_source_remove(timer);
        }
        drop(Box::from_raw(data.cast::<Zeroizing<Vec<u8>>>()));
    }
}
unsafe extern "C" fn expire(board: Ptr) -> i32 {
    TIMER.set(0);
    // SAFETY: A clipboard ownership change removes this timeout on the GTK thread.
    unsafe {
        gtk_clipboard_clear(board);
    }
    0
}
fn board() -> Ptr {
    // SAFETY: GTK has a default display and the atom name has static lifetime.
    unsafe { gtk_clipboard_get(gdk_atom_intern_static_string(c"CLIPBOARD".as_ptr())) }
}
pub(super) fn clear_value() {
    if END.get().is_some() || TIMER.get() != 0 {
        clear();
    }
}
pub fn clear() {
    END.set(None);
    if let Some((mut child, _)) = CHILD.take() {
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_millis(350);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }

    if TIMER.get() != 0 {
        // SAFETY: Only an active owner has a timer. Clear synchronously releases its buffer.
        unsafe {
            gtk_clipboard_clear(board());
        }
    }
}
pub fn copy(bytes: Zeroizing<Vec<u8>>, seconds: u32) -> Result<()> {
    ensure!(
        (1..=300).contains(&seconds)
            && !bytes.is_empty()
            && bytes.len() <= 1024 * 1024
            && !bytes.contains(&0),
        "Empty or unsupported clipboard field"
    );
    std::str::from_utf8(&bytes)?;
    let mut text = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    text.extend_from_slice(&bytes);
    text.push(0);
    drop(bytes);
    clear_value();
    let targets = [
        c"UTF8_STRING",
        c"text/plain;charset=utf-8",
        c"text/plain",
        c"x-kde-passwordManagerHint",
    ]
    .map(|s| Target {
        name: s.as_ptr(),
        flags: 0,
        info: u32::from(s == c"x-kde-passwordManagerHint"),
    });
    let data = Box::into_raw(Box::new(text));
    // SAFETY: GTK copies the targets. Either lost or the failed registration frees data.
    unsafe {
        let board = board();
        if gtk_clipboard_set_with_data(
            board,
            targets.as_ptr(),
            targets.len() as u32,
            provide,
            lost,
            data.cast(),
        ) == 0
        {
            drop(Box::from_raw(data));
            anyhow::bail!("Clipboard unavailable")
        }
        END.set(Some(Instant::now() + Duration::from_secs(seconds.into())));
        TIMER.set(g_timeout_add(seconds * 1000, expire, board));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn test_text() -> Option<Vec<u8>> {
    unsafe extern "C" {
        fn gtk_clipboard_wait_for_text(board: Ptr) -> *mut c_char;
        fn g_free(p: Ptr);
    }
    // SAFETY: GTK gives the test ownership of the returned NUL-terminated buffer.
    unsafe {
        let text = gtk_clipboard_wait_for_text(board());
        if text.is_null() {
            return None;
        }
        let bytes = std::ffi::CStr::from_ptr(text).to_bytes().to_vec();
        g_free(text.cast());
        Some(bytes)
    }
}

#[cfg(test)]
#[test]
fn private_clipboard() -> Result<()> {
    use std::{ffi::CStr, process::Command, time::Duration};
    if std::env::var_os("KEERUST_XVFB_TEST").is_none() {
        let status = Command::new("xvfb-run")
            .arg("-a")
            .arg(std::env::current_exe()?)
            .args(["--exact", "desktop::clipboard::private_clipboard"])
            .env("KEERUST_XVFB_TEST", "1")
            .env("GDK_BACKEND", "x11")
            .env_remove("WAYLAND_DISPLAY")
            .status()?;
        ensure!(status.success(), "Private display test failed");
        return Ok(());
    }
    super::gtk::init()?;
    unsafe extern "C" {
        fn gtk_clipboard_wait_for_contents(board: Ptr, target: Ptr) -> Ptr;
        fn gtk_selection_data_get_data(data: Ptr) -> *const u8;
        fn gtk_selection_data_get_length(data: Ptr) -> i32;
        fn gtk_selection_data_free(data: Ptr);
        fn gtk_clipboard_wait_for_text(board: Ptr) -> *mut c_char;
        fn gtk_clipboard_set_text(board: Ptr, text: *const c_char, len: i32);
        fn g_main_context_iteration(ctx: Ptr, wait: i32) -> i32;
        fn g_free(p: Ptr);
    }
    let read = || {
        // SAFETY: GTK returns either null or a caller-owned string.
        unsafe {
            let p = gtk_clipboard_wait_for_text(board());
            if p.is_null() {
                return None;
            }
            let value = CStr::from_ptr(p).to_bytes().to_vec();
            g_free(p.cast());
            Some(value)
        }
    };
    let tick = || {
        std::thread::sleep(Duration::from_millis(1100));
        // SAFETY: The test process owns the default GTK context.
        unsafe { while g_main_context_iteration(std::ptr::null_mut(), 0) != 0 {} }
    };
    super::gtk::memory_warning(super::protection::warning().unwrap_or("Test"))?;
    assert_eq!(
        read().as_deref(),
        Some(super::protection::LAUNCH.as_bytes())
    );
    clear();
    copy(Zeroizing::new(b"temporary".to_vec()), 1)?;
    assert_eq!(read().as_deref(), Some(b"temporary".as_slice()));
    // SAFETY: Read only the returned selection length before releasing the data.
    unsafe {
        let data = gtk_clipboard_wait_for_contents(
            board(),
            gdk_atom_intern_static_string(c"x-kde-passwordManagerHint".as_ptr()),
        );
        assert!(!data.is_null());
        assert_eq!(gtk_selection_data_get_length(data), 6);
        assert_eq!(
            std::slice::from_raw_parts(gtk_selection_data_get_data(data), 6),
            b"secret"
        );
        gtk_selection_data_free(data);
    }
    tick();
    assert_eq!(read(), None);
    copy(Zeroizing::new(b"temporary".to_vec()), 1)?;
    // SAFETY: The replacement text is static on the private test display.
    unsafe {
        gtk_clipboard_set_text(board(), c"replacement".as_ptr(), -1);
    }
    tick();
    clear();
    assert_eq!(read().as_deref(), Some(b"replacement".as_slice()));
    copy(Zeroizing::new(b"first".to_vec()), 1)?;
    assert_eq!(read().as_deref(), Some(b"first".as_slice()));
    // SAFETY: GTK owns the data until each returned selection is freed.
    unsafe {
        for mime in [c"UTF8_STRING", c"text/plain;charset=utf-8", c"text/plain"] {
            let data = gtk_clipboard_wait_for_contents(
                board(),
                gdk_atom_intern_static_string(mime.as_ptr()),
            );
            assert!(!data.is_null());
            assert_eq!(gtk_selection_data_get_length(data), 5);
            assert_eq!(
                std::slice::from_raw_parts(gtk_selection_data_get_data(data), 5),
                b"first",
            );
            gtk_selection_data_free(data);
        }
    }
    assert_eq!(remaining(), Some(1));
    copy(Zeroizing::new(b"last".to_vec()), 10)?;
    tick();
    assert_eq!(read().as_deref(), Some(b"last".as_slice()));
    assert!(remaining().is_some());
    clear();
    assert_eq!(remaining(), None);
    assert_eq!(read(), None);
    Ok(())
}

#[cfg(test)]
#[test]
fn clear_reaps_a_stalled_clipboard_worker() -> Result<()> {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    CHILD.set(Some((child, false)));
    let start = Instant::now();
    clear();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    Ok(())
}
