pub(super) mod broker;
use anyhow::{Context, Result, bail, ensure};
use keerust::keys::{Device, Reply, probe_slot};
use std::{
    ffi::c_void,
    os::unix::{ffi::OsStrExt, net::UnixDatagram},
    path::Path,
    process::Child,
    ptr::null_mut,
};
use zeroize::Zeroizing;

#[link(name = "ykpers-1")]
unsafe extern "C" {
    fn kr_usb_monitor(callback: extern "C" fn(), removed: extern "C" fn()) -> i32;
    fn kr_usb_stop();
    fn kr_usb_wait(owner: *mut c_void, channel: i32) -> i32;
    fn kr_usb_open(owner: *mut *mut c_void) -> *mut c_void;
    fn kr_usb_begin(owner: *mut c_void) -> i32;
    fn kr_usb_end(owner: *mut c_void);
    fn kr_usb_close(owner: *mut c_void);
    fn yk_init() -> i32;
    fn yk_release() -> i32;
    fn yk_open_first_key() -> *mut c_void;
    fn yk_close_key(key: *mut c_void) -> i32;
    fn yk_get_serial(key: *mut c_void, slot: u8, flags: u32, serial: *mut u32) -> i32;
    fn yk_challenge_response(
        key: *mut c_void,
        command: u8,
        block: i32,
        len: u32,
        input: *const u8,
        size: u32,
        output: *mut u8,
    ) -> i32;
    fn _yk_errno_location() -> *const i32;
}

pub(super) struct Token {
    key: *mut c_void,
    owner: *mut c_void,
    portal: bool,
}

impl Token {
    pub fn open() -> Result<Self> {
        let portal = std::path::Path::new("/.flatpak-info").exists();
        ensure!(
            // SAFETY: One driver per worker on its main thread.
            portal || unsafe { yk_init() } != 0,
            "Cannot initialize YubiKey"
        );
        Ok(Self {
            key: null_mut(),
            owner: null_mut(),
            portal,
        })
    }
    pub fn connect(&mut self) -> Result<()> {
        self.close();
        // SAFETY: The driver is initialized and this token owns the returned handle.
        self.key = unsafe {
            if self.portal {
                kr_usb_open(&mut self.owner)
            } else {
                yk_open_first_key()
            }
        };
        ensure!(!self.key.is_null(), "No accessible YubiKey");
        Ok(())
    }
    fn transfer<T>(&mut self, f: impl FnOnce(*mut c_void) -> T) -> Option<T> {
        if self.key.is_null() {
            return None;
        }
        // SAFETY: A connected portal token owns both handles throughout the transfer.
        unsafe {
            if self.portal && kr_usb_begin(self.owner) == 0 {
                return None;
            }
            let value = f(self.key);
            if self.portal {
                kr_usb_end(self.owner);
            }
            Some(value)
        }
    }
    fn serial(&mut self) -> u32 {
        let mut serial = 0;
        // SAFETY: connect established a live key and serial is writable.
        self.transfer(|key| unsafe { yk_get_serial(key, 1, 0, &mut serial) });
        serial
    }
    fn close(&mut self) {
        if !self.key.is_null() {
            // SAFETY: Take the sole live driver handle exactly once.
            unsafe {
                if self.portal {
                    kr_usb_close(self.owner);
                    self.owner = null_mut();
                } else {
                    yk_close_key(self.key);
                }
                self.key = null_mut();
            }
        }
    }
}
impl Drop for Token {
    fn drop(&mut self) {
        self.close();
        if self.portal {
            return;
        }
        // SAFETY: Only a successfully initialized driver constructs Token.
        unsafe {
            yk_release();
        }
    }
}
impl Device for Token {
    fn first(&mut self) -> Result<u32> {
        if !self.portal || self.key.is_null() {
            self.connect()?;
        }
        Ok(self.serial())
    }
    fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
        let cmd = match slot {
            1 => 0x30,
            2 => 0x38,
            _ => return Reply::Error,
        };
        let mut output = Zeroizing::new([0u8; 64]);
        // SAFETY: Both buffers have the 64 bytes required by ykcore and the handle is live.
        self.transfer(|key| unsafe {
            if yk_challenge_response(
                key,
                cmd,
                block.into(),
                64,
                input.as_ptr(),
                64,
                output.as_mut_ptr(),
            ) != 0
            {
                let mut digest = [0; 20];
                digest.copy_from_slice(&output[..20]);
                Reply::Response(digest)
            } else if *_yk_errno_location() == 0x0b {
                Reply::Touch
            } else {
                Reply::Error
            }
        })
        .unwrap_or(Reply::Error)
    }
}

pub fn scan_order(enabled: bool, index: i32) -> &'static str {
    match (enabled, index) {
        (true, 0) => "1",
        (true, 1) => "2",
        (false, 0) => "prefer-1",
        _ => "prefer-2",
    }
}

fn block(socket: &UnixDatagram) -> Result<()> {
    // Detect polling sets O_NONBLOCK. A read timeout also returns EAGAIN,
    // so clear both and wait for the peer (including slow Argon2 work).
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(None)?;
    socket.set_write_timeout(None)?;
    Ok(())
}

fn wait_io<T>(mut f: impl FnMut() -> std::io::Result<T>) -> Result<T> {
    // Long deadline: entry prompts can take minutes; the helper must stay up.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    bail!("yubikey helper: resource temporarily unavailable");
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                bail!("YubiKey helper stopped. Detect the key again.");
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Receive one datagram, waiting through transient EAGAIN.
fn recv_datagram(socket: &UnixDatagram, buf: &mut [u8]) -> Result<usize> {
    block(socket)?;
    wait_io(|| socket.recv(buf))
}

/// Send one datagram, waiting through transient EAGAIN.
fn send_datagram(socket: &UnixDatagram, buf: &[u8]) -> Result<()> {
    block(socket)?;
    wait_io(|| socket.send(buf))?;
    Ok(())
}

pub(super) struct Pending {
    child: Option<Child>,
    pub(super) socket: UnixDatagram,
    passive: [bool; 2],
}

impl Pending {
    pub fn new(child: Child, socket: UnixDatagram, report: &str) -> Self {
        let _ = block(&socket);
        Self {
            child: Some(child),
            socket,
            passive: ["1", "2"].map(|id| {
                report.lines().any(|line| {
                    line.split_once('\t')
                        .is_some_and(|(slot, label)| slot == id && label.ends_with(" - Passive"))
                })
            }),
        }
    }

    pub fn prompt(&self, slot: u8) -> &'static str {
        if self.passive.get(usize::from(slot.saturating_sub(1))) == Some(&true) {
            "Passive challenge-response. No touch required."
        } else {
            "Using the detected YubiKey. Touch the key if it blinks."
        }
    }

    /// Run one vault action on the already-open key (no extra USB allow).
    pub fn call(
        &mut self,
        action: &str,
        path: &Path,
        index: usize,
        input: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.send(action, path, index, input)?;
        self.receive()
    }
    pub(super) fn send(&self, action: &str, path: &Path, index: usize, input: &[u8]) -> Result<()> {
        block(&self.socket)?;
        send_request(&self.socket, action, path, index, input)
    }
    pub(super) fn receive(&self) -> Result<Zeroizing<Vec<u8>>> {
        let raw = Self::receive_from(&self.socket)?;
        if raw.first() == Some(&0xff) {
            bail!(
                "{}",
                String::from_utf8_lossy(&raw[1..])
                    .trim()
                    .trim_start_matches("Error: ")
            );
        }
        Ok(raw)
    }

    pub(super) fn receive_from(socket: &UnixDatagram) -> Result<Zeroizing<Vec<u8>>> {
        let mut len = [0u8; 4];
        ensure!(
            socket.recv(&mut len)? == len.len(),
            "YubiKey helper stopped. Detect the key again."
        );
        let n = u32::from_le_bytes(len) as usize;
        ensure!(n <= 16 * 1024 * 1024, "yubikey response too large");
        let mut buf = Zeroizing::new(vec![0; n]);
        if buf.is_empty() {
            ensure!(socket.recv(&mut buf)? == 0, "Invalid YubiKey response");
        }
        let mut offset = 0;
        while offset < n {
            let read = socket.recv(&mut buf[offset..])?;
            ensure!(read != 0, "Incomplete YubiKey response");
            offset += read;
        }
        Ok(buf)
    }
}

pub(super) fn send_request(
    socket: &UnixDatagram,
    action: &str,
    path: &Path,
    index: usize,
    input: &[u8],
) -> Result<()> {
    send_request_with_broker(socket, action, path, index, input, broker::current()?)
}

pub(super) fn send_request_with_broker(
    socket: &UnixDatagram,
    action: &str,
    path: &Path,
    index: usize,
    input: &[u8],
    channel: Option<UnixDatagram>,
) -> Result<()> {
    let mut header = format!("{action}\0{index}\0").into_bytes();
    header.extend_from_slice(path.as_os_str().as_bytes());
    ensure!(header.len() <= 8192, "Database path too long");
    // A renewed USB approval belongs to a new worker. Never replay an operation.
    if let Some(channel) = channel {
        broker::send_fd(socket, &header, &channel)?;
    } else {
        send_datagram(socket, &header)?;
    }
    send_datagram(socket, input)?;
    Ok(())
}
impl Drop for Pending {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Pending {
    pub(super) fn running(&mut self) -> Result<bool> {
        self.child
            .as_mut()
            .context("Missing YubiKey helper")?
            .try_wait()
            .map(|status| status.is_none())
            .map_err(Into::into)
    }
}

fn finish_scan(socket: &UnixDatagram, token: Box<dyn Device>) -> Result<()> {
    use anyhow::Context;
    let mut device = Some(token);
    block(socket)?;
    loop {
        let mut header = [0; 8193];
        // Block for the next command. A closed peer or empty datagram ends the session.
        let (n, channel) = match broker::receive(socket, &mut header) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 || header[..n] == *b"quit" {
            break;
        }
        ensure!(n <= 8192, "Database path too long");
        if let Some(fd) = channel {
            device = Some(Box::new(broker::Client(UnixDatagram::from(fd))));
        }
        let mut fields = header[..n].splitn(3, |b| *b == 0);
        let action = std::str::from_utf8(fields.next().context("Missing action")?)?;
        let index: usize = std::str::from_utf8(fields.next().context("Missing index")?)?.parse()?;
        let path = Path::new(std::ffi::OsStr::from_bytes(
            fields.next().context("Missing path")?,
        ));
        let mut raw = keerust::vault::Locked::<65537>::new()?;
        let used = recv_datagram(socket, &mut *raw)?;
        ensure!(used <= 65536, "input exceeds limit");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::worker(
                action,
                path,
                index,
                &raw[..used],
                true,
                &mut device,
                &mut |frame| {
                    send_datagram(socket, &u32::try_from(frame.len())?.to_le_bytes())?;
                    send_datagram(socket, frame)?;
                    if frame.first() == Some(&0xfd) {
                        let mut ack = [0];
                        ensure!(
                            recv_datagram(socket, &mut ack)? == 1 && ack == [1],
                            "Desktop session refused Auto-Type"
                        );
                    }
                    Ok(())
                },
            )
        }));
        let value = match outcome {
            Ok(Ok(value)) => value,
            Ok(Err(e)) => {
                let mut msg = Zeroizing::new(vec![0xff]);
                msg.extend_from_slice(format!("{e:#}").as_bytes());
                let mut len = [0u8; 4];
                len.copy_from_slice(&(msg.len() as u32).to_le_bytes());
                send_datagram(socket, &len)?;
                send_datagram(socket, &msg)?;
                continue;
            }
            Err(_) => {
                let mut msg = Zeroizing::new(vec![0xff]);
                msg.extend_from_slice(b"yubikey worker panicked");
                let mut len = [0u8; 4];
                len.copy_from_slice(&(msg.len() as u32).to_le_bytes());
                send_datagram(socket, &len)?;
                send_datagram(socket, &msg)?;
                continue;
            }
        };
        let mut len = [0u8; 4];
        len.copy_from_slice(&(value.len() as u32).to_le_bytes());
        send_datagram(socket, &len)?;
        if value.is_empty() {
            send_datagram(socket, &[])?;
        }
        for chunk in value.as_bytes().chunks(64 * 1024) {
            send_datagram(socket, chunk)?;
        }
    }
    Ok(())
}

pub(super) fn detector(order: &str) -> Result<(Child, UnixDatagram)> {
    let (reader, writer) = UnixDatagram::pair()?;
    reader.set_nonblocking(true)?;
    let channel = Path::new("/.flatpak-info")
        .exists()
        .then(|| {
            monitor();
            broker::connection()
        })
        .transpose()?;
    if let Some(connection) = &channel {
        broker::send_fd(&reader, &[1], connection)?;
    }
    let mut command = super::worker_command()?;
    command.args(["--desktop", "detect-yubikey", order]);
    if channel.is_some() {
        command.arg("shared");
    }
    let child = command
        .stdin(std::os::fd::OwnedFd::from(writer))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    Ok((child, reader))
}

extern "C" fn added() {
    if super::clipboard::automatic() {
        let _ = broker::connection();
    }
}

pub(super) fn monitor() -> bool {
    // SAFETY: GLib delivers device changes on the GTK thread.
    Path::new("/.flatpak-info").exists()
        && unsafe { kr_usb_monitor(added, super::gtk::token_removed) != 0 }
}
pub(super) fn stop() {
    // SAFETY: The GTK thread owns this subscription.
    unsafe {
        kr_usb_stop();
    }
    release_access();
}

pub(super) fn release_access() {
    broker::stop();
}

pub(super) fn manual() -> Result<Option<Pending>> {
    if !Path::new("/.flatpak-info").exists() {
        return Ok(None);
    }
    let (child, socket) = detector("use")?;
    Ok(Some(Pending::new(child, socket, "")))
}

pub fn scan() -> Result<()> {
    let socket = UnixDatagram::from(rustix::io::dup(std::io::stdin())?);
    let arg = std::env::args().nth(3);
    let mode = arg.as_deref().unwrap_or("prefer-2");
    let shared = std::env::args().nth(4).as_deref() == Some("shared");
    let order: &[u8] = match mode {
        "use" if shared => return finish_scan(&socket, Box::new(broker::Client::attach(&socket)?)),
        "1" => &[1],
        "2" => &[2],
        "prefer-2" => &[2, 1],
        "prefer-1" => &[1, 2],
        _ => bail!("Invalid YubiKey slot"),
    };
    let mut token: Box<dyn Device> = if shared {
        let client = broker::Client::attach(&socket)?;
        client.ready()?;
        Box::new(client)
    } else {
        Box::new(Token::open()?)
    };
    send_datagram(&socket, b"serial\n")?;
    let serial = token.first()?;
    scan_slots(&socket, token, serial, order)?;
    Ok(())
}

pub(super) fn scan_slots(
    socket: &UnixDatagram,
    mut token: Box<dyn Device>,
    serial: u32,
    order: &[u8],
) -> Result<Option<Zeroizing<String>>> {
    for &slot in order {
        send_datagram(socket, if slot == 1 { b"slot1\n" } else { b"slot2\n" })?;
        let mut probe = || probe_slot(token.as_mut(), serial, slot);
        if let Some(name) = probe().or_else(probe) {
            send_datagram(socket, format!("{slot}\t{name}\n").as_bytes())?;
            finish_scan(socket, token)?;
            return Ok(None);
        }
    }
    send_datagram(socket, b"done\n")?;
    Ok(None)
}

pub fn choices(report: &str) -> Result<([(u8, String); 2], usize)> {
    let mut slots = [
        (1, "Slot 1 (manual)".to_owned()),
        (2, "Slot 2 (manual)".to_owned()),
    ];
    let mut active = None;
    let mut seen = [false; 2];
    for line in report.lines() {
        let (slot, label) = line
            .split_once('\t')
            .ok_or_else(|| anyhow::anyhow!("Invalid YubiKey report"))?;
        let i = match slot {
            "1" => 0,
            "2" => 1,
            _ => anyhow::bail!("Invalid YubiKey slot"),
        };
        ensure!(!label.is_empty() && !seen[i], "Invalid YubiKey report");
        seen[i] = true;
        active.get_or_insert(i);
        slots[i].1 = label.to_owned();
    }
    Ok((slots, active.unwrap_or(0)))
}

#[test]
fn manual_and_detected_slots() -> Result<()> {
    assert_eq!(scan_order(true, -1), "prefer-2");
    assert_eq!(scan_order(false, -1), "prefer-2");
    assert_eq!(scan_order(false, 0), "prefer-1");
    assert_eq!(scan_order(true, 0), "1");
    assert_eq!(scan_order(true, 1), "2");
    assert_eq!(scan_order(false, 1), "prefer-2");
    let (manual, index) = choices("")?;
    assert_eq!(manual[index].0, 1);
    assert_eq!(manual[1].0, 2);
    let (slots, index) = choices("2\tSlot 2 - Press\n")?;
    assert_eq!(slots[index].0, 2);
    let (slots, index) = choices("2\tSlot 2 - Passive\n1\tSlot 1 - Press\n")?;
    assert_eq!(slots[index].0, 2);
    assert_eq!(slots[0].1, "Slot 1 - Press");
    assert!(choices("1\tA\n1\tB").is_err());
    assert!(choices("3\tunknown").is_err());
    Ok(())
}
