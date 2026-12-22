use super::{Device, Reply, Token, UnixDatagram};
use anyhow::{Context, Result, ensure};
use keerust::vault::Locked;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    cell::RefCell,
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::{Child, Stdio},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

struct Broker {
    child: Child,
    channel: UnixDatagram,
}

thread_local! {
    static ACTIVE:RefCell<Option<Broker>>=const{RefCell::new(None)};
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.channel.send(b"quit");
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) fn stop() {
    drop(ACTIVE.take());
}

pub(in crate::desktop) fn current() -> Result<Option<UnixDatagram>> {
    ACTIVE.with_borrow_mut(|active| {
        if let Some(broker) = active
            && broker.child.try_wait()?.is_none()
        {
            return Ok(Some(broker.channel.try_clone()?));
        }
        Ok(None)
    })
}

pub(super) fn connection() -> Result<UnixDatagram> {
    if let Some(channel) = current()? {
        return Ok(channel);
    }
    ACTIVE.with_borrow_mut(|active| {
        let (channel, worker) = UnixDatagram::pair()?;
        channel.set_write_timeout(Some(Duration::from_secs(1)))?;
        let client = channel.try_clone()?;
        let mut command = super::super::worker_command()?;
        if let Some(parent) = super::super::gtk::usb_parent() {
            use std::os::unix::ffi::OsStrExt;
            command.env(
                "KEERUST_USB_PARENT",
                std::ffi::OsStr::from_bytes(parent.to_bytes()),
            );
        }
        let child = command
            .args(["--desktop", "yubikey-broker"])
            .stdin(OwnedFd::from(worker))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?;
        *active = Some(Broker { child, channel });
        Ok(client)
    })
}

pub(super) fn send_fd(socket: &UnixDatagram, data: &[u8], fd: &impl AsFd) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let rights = [fd.as_fd()];
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&rights)),
        "Missing YubiKey channel"
    );
    ensure!(
        sendmsg(
            socket,
            &[IoSlice::new(data)],
            &mut control,
            SendFlags::NOSIGNAL
        )? == data.len(),
        "Short YubiKey request"
    );
    Ok(())
}

pub(super) fn receive(socket: &UnixDatagram, buf: &mut [u8]) -> Result<(usize, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let fd = control.drain().find_map(|item| match item {
        RecvAncillaryMessage::ScmRights(mut rights) => rights.next(),
        _ => None,
    });
    ensure!(
        !msg.flags
            .intersects(rustix::net::ReturnFlags::TRUNC | rustix::net::ReturnFlags::CTRUNC),
        "Truncated YubiKey request"
    );
    Ok((msg.bytes, fd))
}

pub(super) struct Client(pub(super) UnixDatagram);
impl Client {
    pub(super) fn attach(socket: &UnixDatagram) -> Result<Self> {
        let mut marker = [0];
        let (n, fd) = receive(socket, &mut marker)?;
        ensure!(n == 1 && marker == [1], "Invalid YubiKey channel");
        Ok(Self(UnixDatagram::from(
            fd.context("Missing YubiKey channel")?,
        )))
    }

    pub(super) fn ready(&self) -> Result<()> {
        let mut reply = [0];
        self.exchange(&[3], &mut reply)?;
        ensure!(reply == [1], "YubiKey access denied");
        Ok(())
    }

    fn exchange(&self, request: &[u8], response: &mut [u8]) -> Result<()> {
        // A private reply pipe prevents a cancelled scan from feeding a later unlock.
        let (mut reader, writer) = UnixStream::pair()?;
        reader.set_read_timeout(Some(Duration::from_secs(90)))?;
        send_fd(&self.0, request, &writer)?;
        drop(writer);
        reader.read_exact(response)?;
        Ok(())
    }
}
impl Device for Client {
    fn first(&mut self) -> Result<u32> {
        let mut serial = [0; 4];
        self.exchange(&[0], &mut serial).map_err(|_| {
            anyhow::anyhow!("YubiKey connection ended.\nReconnect the key and try again. If needed, reopen the database.")
        })?;
        Ok(u32::from_le_bytes(serial))
    }
    fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
        let mut request = Zeroizing::new([0; 66]);
        request[0] = slot;
        request[1] = block.into();
        request[2..].copy_from_slice(input);
        let mut response = Zeroizing::new([0; 21]);
        if self.exchange(&*request, &mut *response).is_err() {
            return Reply::Error;
        }
        match response[0] {
            1 => {
                let mut digest = [0; 20];
                digest.copy_from_slice(&response[1..]);
                Reply::Response(digest)
            }
            2 => Reply::Touch,
            _ => Reply::Error,
        }
    }
}

pub(crate) fn run() -> Result<()> {
    let socket = UnixDatagram::from(rustix::io::dup(std::io::stdin())?);
    let mut token = Token::open()?;
    token.connect()?;
    let owner = token.owner;
    serve(&socket, &mut token, || {
        // SAFETY: The connected portal token owns the USB handle throughout serve.
        owner.is_null() || unsafe { super::kr_usb_wait(owner, socket.as_raw_fd()) != 0 }
    })
}

fn serve(socket: &UnixDatagram, device: &mut dyn Device, ready: impl Fn() -> bool) -> Result<()> {
    while ready() {
        let mut request = Locked::<66>::new()?;
        let (n, fd) = receive(socket, &mut *request)?;
        let data = &request[..n];
        if data == b"quit" && fd.is_none() {
            return Ok(());
        }
        let Some(fd) = fd else { continue };
        let mut writer = UnixStream::from(fd);
        if data == [3] {
            let _ = writer.write_all(&[1]);
            continue;
        }
        if data == [0] {
            if let Ok(serial) = device.first() {
                let _ = writer.write_all(&serial.to_le_bytes());
            }
            continue;
        }
        let [slot @ 1..=2, block @ 0..=1, challenge @ ..] = data else {
            continue;
        };
        let Ok(input) = challenge.try_into() else {
            continue;
        };
        let mut response = Locked::<21>::new()?;
        match device.send(*slot, *block != 0, input) {
            Reply::Response(mut digest) => {
                response[0] = 1;
                response[1..].copy_from_slice(&digest);
                digest.zeroize();
            }
            Reply::Touch => response[0] = 2,
            Reply::Error => {}
        }
        let _ = writer.write_all(&*response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeKey(u8);
    impl Device for FakeKey {
        fn first(&mut self) -> Result<u32> {
            Ok(42)
        }
        fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
            self.0 += 1;
            match (slot, block) {
                (1, false) => Reply::Touch,
                (2, true) => Reply::Response([input[0]; 20]),
                _ => Reply::Error,
            }
        }
    }

    #[test]
    fn entry_read_uses_renewed_approval_without_reopening() -> Result<()> {
        use keerust::{keys::Factors, vault};
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("renew");
        let mut old = Factors {
            password: Some("masterpw"),
            ..Default::default()
        };
        let mut key = FakeKey(0);
        vault::rekey(
            include_bytes!("../../../tests/data/Login.kdbx"),
            &mut old,
            &mut Factors {
                password: Some("masterpw"),
                token: Some((&mut key, 2)),
                file: None,
                rqkey: None,
            },
            &path,
        )?;
        let (stale, closed) = UnixDatagram::pair()?;
        drop(closed);
        let (gui, session) = UnixDatagram::pair()?;
        gui.set_read_timeout(Some(Duration::from_secs(10)))?;
        let vault_worker = std::thread::spawn(move || {
            super::super::finish_scan(&session, Box::new(Client(stale)))
        });
        let (approved, usb) = UnixDatagram::pair()?;
        let usb_worker = std::thread::spawn(move || serve(&usb, &mut FakeKey(0), || true));
        let mut header = b"summary\x001\0".to_vec();
        header.extend_from_slice(path.as_os_str().as_bytes());
        for renewed in [false, true] {
            if renewed {
                send_fd(&gui, &header, &approved)?;
            } else {
                gui.send(&header)?;
            }
            gui.send(b"1\0masterpw\0\x002\0")?;
            let mut len = [0; 4];
            gui.recv(&mut len)?;
            let mut reply = vec![0; u32::from_le_bytes(len) as usize];
            gui.recv(&mut reply)?;
            if renewed {
                assert_eq!(reply.split(|&b| b == 0).nth(1), Some("Tést🔑".as_bytes()));
            } else {
                assert!(reply.starts_with(b"\xffYubiKey connection ended"));
            }
        }
        gui.send(b"quit")?;
        approved.send(b"quit")?;
        vault_worker.join().unwrap()?;
        usb_worker.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn independent_sessions_reuse_one_key_until_revocation() -> Result<()> {
        let (channel, worker) = UnixDatagram::pair()?;
        let job = std::thread::spawn(move || -> Result<u8> {
            let mut device = FakeKey(0);
            serve(&worker, &mut device, || true)?;
            Ok(device.0)
        });
        let attach = || -> Result<Client> {
            let (gui, child) = UnixDatagram::pair()?;
            send_fd(&gui, &[1], &channel)?;
            Client::attach(&child)
        };
        for value in [7, 11] {
            let mut client = attach()?;
            client.ready()?;
            assert_eq!(client.first()?, 42);
            assert!(matches!(client.send(1, false, &[0; 64]), Reply::Touch));
            assert!(
                matches!(client.send(2,true,&[value;64]),Reply::Response(bytes) if bytes==[value;20])
            );
            assert!(matches!(client.send(3, true, &[0; 64]), Reply::Error));
        }
        let (reader, writer) = UnixStream::pair()?;
        drop(reader);
        send_fd(&channel, &[0], &writer)?;
        let mut active = attach()?;
        assert_eq!(active.first()?, 42);
        channel.send(b"quit")?;
        assert_eq!(job.join().unwrap()?, 4);
        assert!(matches!(active.send(2, true, &[0; 64]), Reply::Error));
        assert!(
            active
                .first()
                .unwrap_err()
                .to_string()
                .contains("reopen the database")
        );
        assert!(matches!(active.send(2, true, &[0; 64]), Reply::Error));
        Ok(())
    }
}
