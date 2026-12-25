use anyhow::{Result, ensure};
use keerust::typing::{self, Keyboard};
use std::{thread::sleep, time::Duration};

unsafe extern "C" {
    fn kr_shortcut() -> i32;
    fn kr_connect() -> i32;
    fn kr_active() -> i32;
    fn kr_key(symbol: i32, state: u32) -> i32;
    fn kr_close();
}

pub(super) type Relay<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;
struct Session<'a>(Option<&'a mut Relay<'a>>, u16);
impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.0.is_some() {
            return;
        }
        // SAFETY: The sole worker session owns the C state, including partial initialization.
        unsafe { kr_close() }
    }
}

impl Session<'_> {
    fn tap(&mut self, keysym: i32) -> Result<()> {
        if self.1 > 0 {
            self.delay(self.1);
        }
        if let Some(relay) = &mut self.0 {
            let mut frame = zeroize::Zeroizing::new([0xfd; 5]);
            frame[1..].copy_from_slice(&keysym.to_le_bytes());
            return relay(&*frame);
        }
        self.check()?;
        // SAFETY: The worker serializes key events on its active session.
        let press = unsafe { kr_key(keysym, 1) };
        // SAFETY: The same worker retains the session through the matching release.
        let release = unsafe { kr_key(keysym, 0) };
        ensure!(press != 0 && release != 0, "portal refused test input");

        Ok(())
    }
}

impl Keyboard for Session<'_> {
    fn before_typing(&mut self) -> Result<()> {
        for _ in 0..50 {
            self.check()?;
            self.delay(100);
        }
        self.check()
    }

    fn check(&self) -> Result<()> {
        if self.0.is_some() {
            return Ok(());
        }
        // SAFETY: Only the portal worker accesses the C session state.
        ensure!(unsafe { kr_active() } != 0, "portal session ended");
        Ok(())
    }
    fn supports(&self, c: char) -> bool {
        !c.is_control()
    }
    fn shift(&mut self, _: bool) {}
    fn symbol(&mut self, c: char) -> Result<()> {
        ensure!(self.supports(c), "unsupported symbol");
        self.tap(if u32::from(c) <= 255 {
            c as i32
        } else {
            0x01000000 | c as i32
        })
    }
    fn key(&mut self, key: &str) -> Result<()> {
        const XKB_KEY_TAB: i32 = 0xff09;
        ensure!(key == "tab", "only Tab is enabled for login");
        self.tap(XKB_KEY_TAB)
    }
    fn delay(&mut self, d: u16) {
        sleep(Duration::from_millis(d.into()));
    }
}

pub fn run(mode: &str) -> Result<()> {
    with_session(mode, |session| {
        keerust::vault::type_sample_login(mode == "login", session)
    })
}

/// Type a literal command or credential using the same symbol path as Auto-Type.
pub fn type_text(text: &str) -> Result<()> {
    with_session("selected", |session| {
        session.before_typing()?;
        for c in text.chars() {
            typing::symbol(session, c, true)?;
        }
        Ok(())
    })
}

pub fn login(
    data: &[u8],
    f: &mut keerust::keys::Factors,
    index: usize,
    sequence: &str,
    delay: u16,
    relay: Option<&mut Relay<'_>>,
) -> Result<()> {
    if let Some(send) = relay {
        return keerust::vault::type_sequence(
            data,
            f,
            index,
            sequence,
            &mut Session(Some(send), delay),
        );
    }
    with_session("selected", |session| {
        session.1 = delay;
        keerust::vault::type_sequence(data, f, index, sequence, session)
    })
}
fn with_session(mode: &str, send: impl FnOnce(&mut Session) -> Result<()>) -> Result<()> {
    ensure!(
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
        "Wayland session bus unavailable"
    );
    let mut session = Session(None, 0);
    if mode == "shortcut" {
        ensure!(
            // SAFETY: This single-threaded worker starts exactly one shortcut session.
            unsafe { kr_shortcut() } != 0,
            "global shortcut unavailable or cancelled"
        );
        return Ok(());
    }
    // SAFETY: The keyboard worker has exclusive access to the C session.
    ensure!(unsafe { kr_connect() } != 0, "keyboard access unavailable");
    send(&mut session)
}
