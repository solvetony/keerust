use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustix::{
    fs::{MemfdFlags, Mode, SealFlags, fchmod, fcntl_add_seals, memfd_create},
    net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg},
};
use std::{
    fs::File,
    io::{IoSlice, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::PermissionsExt, net::UnixListener},
    },
    path::PathBuf,
    time::{Duration, Instant},
};

const RECEIVER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/keerust-ssh-receiver"));
const RECEIVER_SHA256: Option<&str> = option_env!("KEERUST_RECEIVER_SHA256");
const PREVIOUS_RECEIVER_SHA256: &[&str] = &[
    "dda1161999d41d3c0ac8615200c8022b54c8edd29dde8a69484841600ca3613f",
    "7b5e81cb793f238d79f7f61f234a29406e7df3b0c77eef36dbf9a921a0002128",
    "d90eb3416b00b9536480566251d3eaba27ce62922b7891c0802c9740eac28aa3",
    "57cfd00cd15a75e3891a40a65019c57d609e2e10816f682b54cf9a076a41adc0",
    "d8367f010a573948abaf1a7c5b52c33d5b1763ce335535535b162f45dd814287",
    "0e6d81721e5e06b04c0d1e854392621ef104d5003a1cae984844b82ab13c38c6",
    "58846822fd4ccc0e2fdfcffe80dc80630ecb933a2844ce301489ceb6af5b3a91",
    "4d94e93b3ac3388942e6db9c36de5142a7040ab2a3123be194f98018ebf5e83e",
    "2a5aafbd447f75fd295d837e38c4a1b45f31144495e63d13ca6f32792de61a69",
];
const RECEIVER_NAME: &str = "keerust-ssh-receiver";

fn known_previous(hash: &str) -> bool {
    PREVIOUS_RECEIVER_SHA256.contains(&hash)
}

#[test]
fn receiver_upgrade_requires_a_known_digest() {
    assert!(known_previous(
        "7b5e81cb793f238d79f7f61f234a29406e7df3b0c77eef36dbf9a921a0002128"
    ));
    assert!(known_previous(
        "58846822fd4ccc0e2fdfcffe80dc80630ecb933a2844ce301489ceb6af5b3a91"
    ));
    assert!(known_previous(
        "4d94e93b3ac3388942e6db9c36de5142a7040ab2a3123be194f98018ebf5e83e"
    ));
    assert!(known_previous(
        "2a5aafbd447f75fd295d837e38c4a1b45f31144495e63d13ca6f32792de61a69"
    ));
    assert!(!known_previous(&digest(b"modified receiver")));
}

pub(super) fn receiver_status() -> Result<&'static str> {
    let expected = check_bundle()?;
    let home = std::env::var_os("HOME").context("Missing home directory")?;
    let target = PathBuf::from(home)
        .join(".local/share/keerust/ssh")
        .join(RECEIVER_NAME);
    Ok(match receiver_digest(&target)?.as_deref() {
        None => "Not installed",
        Some(hash) if hash == expected => "Verified",
        Some(hash) if known_previous(hash) => "Upgrade available",
        Some(_) => "Unknown checksum · launch blocked",
    })
}

pub(super) fn ensure_receiver() -> Result<bool> {
    check_bundle()?;
    let home = std::env::var_os("HOME").context("Missing home directory")?;
    let target = PathBuf::from(home)
        .join(".local/share/keerust/ssh")
        .join(RECEIVER_NAME);
    let installed = receiver_digest(&target)?;
    if let Some(installed) = installed.as_deref() {
        if Some(installed) == RECEIVER_SHA256 {
            ensure!(
                std::fs::metadata(&target)?.permissions().mode() & 0o111 != 0,
                "The SSH receiver is not executable"
            );
            return Ok(true);
        }
        ensure!(
            known_previous(installed),
            "The installed SSH receiver does not match any known release. It may have been modified on your host. KeeRust stopped the launch and left the file untouched.\nInstalled SHA-256: {installed}"
        );
    }
    let (explanation, button) = if installed.is_some() {
        (
            "This is a verified older KeeRust SSH receiver. Replace it with the bundled version?",
            "Upgrade SSH receiver",
        )
    } else {
        (
            "Install the KeeRust SSH receiver in ~/.local/share/keerust/ssh? It passes the selected key to host OpenSSH in memory.",
            "Install SSH receiver",
        )
    };
    if !super::gtk::confirm(explanation, button)? {
        return Ok(false);
    }
    install_receiver(&target, installed.as_deref())?;
    Ok(true)
}

fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in keerust::keys::hash(bytes) {
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}

fn check_bundle() -> Result<&'static str> {
    let expected = RECEIVER_SHA256.context("Use a KeeRust build packaged with the SSH receiver")?;
    ensure!(
        digest(RECEIVER) == expected,
        "The bundled SSH receiver failed SHA-256 verification"
    );
    Ok(expected)
}

fn receiver_digest(target: &std::path::Path) -> Result<Option<String>> {
    use rustix::fs::OFlags;
    let mut file = match rustix::fs::open(
        target,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err).context("Cannot safely read the installed SSH receiver"),
        Ok(fd) => File::from(fd),
    };
    ensure!(
        file.metadata()?.is_file(),
        "The installed SSH receiver is not a regular file"
    );
    let mut bytes = Vec::new();
    (&mut file)
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 8 * 1024 * 1024,
        "The installed SSH receiver exceeds the size limit"
    );
    Ok(Some(digest(&bytes)))
}

fn install_receiver(target: &std::path::Path, previous: Option<&str>) -> Result<()> {
    check_bundle()?;
    let directory = target.parent().context("Missing receiver directory")?;
    std::fs::create_dir_all(directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(RECEIVER)?;
    temporary
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    temporary.as_file().sync_all()?;
    if let Some(previous) = previous {
        ensure!(
            receiver_digest(target)?.as_deref() == Some(previous),
            "The SSH receiver changed during setup. KeeRust did not replace it"
        );
        temporary.persist(target)
    } else {
        temporary.persist_noclobber(target)
    }
    .context("Could not install the SSH receiver in ~/.local/share/keerust/ssh")?;
    Ok(())
}

fn host_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32> {
    // A peer outside Flatpak's PID namespace can have PID zero.
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: Both output pointers refer to live writable storage of the declared size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("Cannot verify the host SSH receiver user");
    }
    ensure!(
        length as usize == size_of::<libc::ucred>(),
        "Invalid SSH peer credentials"
    );
    Ok(credentials.uid)
}

pub(super) struct Handoff {
    directory: tempfile::TempDir,
    listener: UnixListener,
    key: File,
    token: String,
    expiry: Instant,
}

impl Handoff {
    pub(super) fn new(key: &str) -> Result<Self> {
        ensure!(
            !key.is_empty() && key.len() <= 65536 && key.starts_with("-----BEGIN "),
            "Invalid IntentAIOps SSH private key"
        );
        let home = std::env::var_os("HOME").context("Missing home directory")?;
        Self::in_directory(key, &PathBuf::from(home).join(".local/share/keerust/ssh"))
    }

    fn in_directory(key: &str, directory: &std::path::Path) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(".keerust-ssh-")
            .tempdir_in(directory)
            .context(
                "Cannot create the SSH handoff socket directory in ~/.local/share/keerust/ssh",
            )?;
        let folder = File::open(directory.path())?;
        let listener =
            UnixListener::bind(format!("/proc/self/fd/{}/key.sock", folder.as_raw_fd()))?;
        listener.set_nonblocking(true)?;

        let mut key_file = File::from(memfd_create(
            "keerust-ssh-key",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        fchmod(&key_file, Mode::RUSR | Mode::WUSR)?;
        key_file.write_all(key.as_bytes())?;
        fcntl_add_seals(
            &key_file,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
        Ok(Self {
            directory,
            listener,
            key: key_file,
            token: URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()),
            expiry: Instant::now() + Duration::from_secs(45),
        })
    }

    pub(super) fn command(&self, target: &str) -> Result<String> {
        let path = self
            .directory
            .path()
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .context("Invalid SSH handoff directory name")?;
        let expected = RECEIVER_SHA256.context("Missing bundled receiver SHA-256")?;
        Ok(format!(
            r#"sh -c 'exec 9<"$HOME/.local/share/keerust/ssh/{RECEIVER_NAME}" || exit 1; sum=$(/usr/bin/sha256sum </proc/self/fd/9) || exit 1; [ "$sum" = "{expected}  -" ] || {{ echo "SSH receiver checksum mismatch" >&2; exit 1; }}; exec /proc/self/fd/9 "$@"' keerust-ssh {path} {} {target}"#,
            self.token
        ))
    }

    pub(super) fn start_wait(&mut self) {
        self.expiry = Instant::now() + Duration::from_secs(45);
    }

    pub(super) fn deliver(&self) -> Result<bool> {
        ensure!(Instant::now() < self.expiry, "SSH key handoff expired");
        let mut stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        if host_uid(&stream)? != rustix::process::geteuid().as_raw() {
            return Ok(false);
        }
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut token = [0; 43];
        if stream.read_exact(&mut token).is_err() || token != self.token.as_bytes() {
            return Ok(false);
        }
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let descriptors = [self.key.as_fd()];
        ensure!(
            control.push(SendAncillaryMessage::ScmRights(&descriptors)),
            "Cannot attach SSH key"
        );
        ensure!(
            sendmsg(
                &stream,
                &[IoSlice::new(b"K")],
                &mut control,
                SendFlags::NOSIGNAL
            )? == 1,
            "Cannot send SSH key"
        );
        Ok(true)
    }
}

#[cfg(test)]
#[test]
fn transfers_only_to_the_holder_of_the_token() -> Result<()> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    use std::{io::IoSliceMut, os::unix::net::UnixStream};
    let parent = tempfile::tempdir()?;
    let sample = "disposable SSH key test bytes";
    let handoff = Handoff::in_directory(sample, parent.path())?;
    let path = handoff.directory.path().join("key.sock");
    let mut rejected = UnixStream::connect(&path)?;
    rejected.write_all(&[b'X'; 43])?;
    assert!(!handoff.deliver()?);
    assert_eq!(rejected.read(&mut [0])?, 0);

    let mut receiver = UnixStream::connect(path)?;
    receiver.write_all(handoff.token.as_bytes())?;
    assert!(handoff.deliver()?);
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut header = [0];
    let result = recvmsg(
        &receiver,
        &mut [IoSliceMut::new(&mut header)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    assert_eq!(result.bytes, 1);
    assert_eq!(header, *b"K");
    let fd = control
        .drain()
        .find_map(|msg| match msg {
            RecvAncillaryMessage::ScmRights(mut rights) => rights.next(),
            _ => None,
        })
        .context("Missing SSH identity descriptor")?;
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    drop(handoff);
    assert_eq!(std::fs::read_to_string(&path)?, sample);
    assert!(
        File::options()
            .write(true)
            .open(path)?
            .write_all(b"changed")
            .is_err()
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn installs_only_bundled_receiver_without_overwriting() -> Result<()> {
    if RECEIVER_SHA256.is_none() {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let target = directory.path().join(RECEIVER_NAME);
    assert!(receiver_digest(&target)?.is_none());
    install_receiver(&target, None)?;
    assert_eq!(receiver_digest(&target)?.as_deref(), RECEIVER_SHA256);
    assert!(install_receiver(&target, None).is_err());
    let mut modified = RECEIVER.to_vec();
    modified[0] ^= 1;
    std::fs::write(&target, &modified)?;
    let modified_digest = digest(&modified);
    assert!(!PREVIOUS_RECEIVER_SHA256.contains(&modified_digest.as_str()));
    assert!(install_receiver(&target, RECEIVER_SHA256).is_err());
    assert_eq!(std::fs::read(&target)?, modified);
    let home = directory.path().join("host");
    let host_directory = home.join(".local/share/keerust/ssh");
    std::fs::create_dir_all(&host_directory)?;
    std::fs::rename(target, host_directory.join(RECEIVER_NAME))?;
    let handoff = Handoff::in_directory("test identity", directory.path())?;
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(handoff.command("22 - localhost")?)
        .env("HOME", &home)
        .output()?;
    assert!(!output.status.success());
    assert_eq!(output.stderr, b"SSH receiver checksum mismatch\n");
    let replaced = host_directory.join(RECEIVER_NAME);
    install_receiver(&replaced, Some(&modified_digest))?;
    assert_eq!(receiver_digest(&replaced)?.as_deref(), RECEIVER_SHA256);
    Ok(())
}

#[cfg(test)]
#[test]
fn installed_rust_receiver_reaches_openssh() -> Result<()> {
    if RECEIVER_SHA256.is_none() {
        return Ok(());
    }
    let home = tempfile::tempdir()?;
    install_receiver(
        &home
            .path()
            .join(".local/share/keerust/ssh")
            .join(RECEIVER_NAME),
        None,
    )?;
    let sandbox = tempfile::tempdir()?;
    let sandbox_bin = sandbox.path().join("mounted-bin");
    std::os::unix::fs::symlink(home.path().join(".local/share/keerust/ssh"), &sandbox_bin)?;
    let handoff = Handoff::in_directory("disposable test identity", &sandbox_bin)?;
    let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
    tcp.set_nonblocking(true)?;
    let port = tcp.local_addr()?.port();
    let mut child = std::process::Command::new("sh")
        .args(["-c", &handoff.command(&format!("{port} - 127.0.0.1 1080"))?])
        .env("HOME", home.path())
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !handoff.deliver()? {
            ensure!(
                child.try_wait()?.is_none(),
                "Receiver exited before reading the key"
            );
            ensure!(
                Instant::now() < deadline,
                "Receiver did not request the key"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        loop {
            match tcp.accept() {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(err.into()),
            }
            ensure!(
                child.try_wait()?.is_none(),
                "Receiver exited before OpenSSH connected"
            );
            ensure!(
                Instant::now() < deadline,
                "OpenSSH did not reach the test socket"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    let _ = child.kill();
    let output = child.wait_with_output()?;
    result.with_context(|| String::from_utf8_lossy(&output.stderr).into_owned())
}
