use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{OFlags, SealFlags, fcntl_get_seals, open},
    net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg, sockopt},
};
use std::{
    io::{IoSliceMut, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    path::PathBuf,
    process::Command,
    time::Duration,
};

fn main() -> Result<()> {
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [path, token, port, user, host, tunnel @ ..] = args.as_slice() else {
        anyhow::bail!("Run the complete SSH command supplied by KeeRust");
    };
    ensure!(
        token.len() == 43
            && token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
        "Invalid SSH handoff token"
    );
    ensure!(
        port.parse::<u16>().is_ok_and(|port| port != 0),
        "Invalid SSH port"
    );
    ensure!(
        user == "-"
            || (user.starts_with(|c: char| c.is_ascii_alphanumeric())
                && user
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))),
        "Invalid SSH username"
    );
    ensure!(
        host.starts_with(|c: char| c.is_ascii_alphanumeric() || c == ':')
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:-".contains(&c)),
        "Invalid SSH host"
    );

    let socks = match tunnel {
        [] => None,
        [port] => Some(
            port.parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .context("Invalid local SOCKS port")?,
        ),
        _ => anyhow::bail!("Invalid SSH tunnel arguments"),
    };

    let key = receive_key(path, token)?;
    let size = usize::try_from(rustix::fs::fstat(&key)?.st_size)?;
    ensure!((1..=65536).contains(&size), "Invalid identity size");
    // SAFETY: The sealed file cannot shrink. The mapping is read-only until unmapped.
    let mapping = unsafe {
        use rustix::mm::{MapFlags, ProtFlags, mlock, mmap};
        let mapping = mmap(
            std::ptr::null_mut(),
            size,
            ProtFlags::READ,
            MapFlags::SHARED,
            &key,
            0,
        )?;
        mlock(mapping, size).context("Cannot lock SSH identity in memory")?;
        mapping
    };
    // OpenSSH closes inherited descriptors at startup.
    let identity = format!("/proc/{}/fd/{}", std::process::id(), key.as_raw_fd());
    let mut ssh = Command::new("/usr/bin/ssh");
    ssh.args([
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "StrictHostKeyChecking=ask",
        "-i",
        &identity,
        "-p",
        port,
    ]);
    if let Some(port) = socks {
        ssh.args([
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "-D",
            &format!("127.0.0.1:{port}"),
        ]);
    }
    if user != "-" {
        ssh.args(["-l", user]);
    }
    let mut child = ssh
        .args(["--", host])
        .spawn()
        .context("Cannot start host OpenSSH at /usr/bin/ssh")?;
    // Bound exposure even for long-lived tunnels. OpenSSH may need retries during login.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while std::time::Instant::now() < deadline && child.try_wait()?.is_none() {
        std::thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: No pointer into this mapping escaped the receiver.
    unsafe { rustix::mm::munmap(mapping, size)? };
    drop(key);
    let status = child.wait()?;
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
    );
}

fn receive_key(path: &str, token: &str) -> Result<OwnedFd> {
    let suffix = path
        .strip_prefix(".keerust-ssh-")
        .context("Invalid SSH handoff directory name")?;
    ensure!(
        (1..=32).contains(&suffix.len()) && suffix.bytes().all(|c| c.is_ascii_alphanumeric()),
        "Invalid SSH handoff directory name"
    );
    let home = std::env::var_os("HOME").context("Missing host home directory")?;
    let folder = open(
        PathBuf::from(home)
            .join(".local/share/keerust/ssh")
            .join(path),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .context(
        "KeeRust handoff directory is unavailable. Start a fresh SSH connection from KeeRust",
    )?;
    let mut stream = UnixStream::connect(format!("/proc/self/fd/{}/key.sock", folder.as_raw_fd()))
        .context("Cannot connect to the KeeRust handoff socket. Start a fresh SSH connection from KeeRust")?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    ensure!(
        sockopt::socket_peercred(&stream)?.uid == rustix::process::geteuid(),
        "KeeRust handoff belongs to another user"
    );
    stream
        .write_all(token.as_bytes())
        .context("Cannot send the SSH handoff token")?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut marker = [0];
    let reply = recvmsg(
        &stream,
        &mut [IoSliceMut::new(&mut marker)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .context("Could not receive the SSH key from KeeRust")?;
    ensure!(
        reply.bytes == 1
            && marker == *b"K"
            && !reply
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "KeeRust did not send a key. The handoff may have expired or been rejected"
    );
    let mut rights = control
        .drain()
        .filter_map(|message| match message {
            RecvAncillaryMessage::ScmRights(rights) => Some(rights),
            _ => None,
        })
        .flatten();
    let key = rights.next().context("Missing SSH identity descriptor")?;
    ensure!(
        rights.next().is_none(),
        "Unexpected extra SSH identity descriptor"
    );
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    ensure!(
        fcntl_get_seals(&key)?.contains(seals),
        "SSH identity descriptor is not sealed"
    );
    Ok(key)
}
