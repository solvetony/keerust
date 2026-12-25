use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead;
use serde::{Deserialize, Serialize};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStringExt;

pub(super) const GROUP: &str = "IntentAIOps SSH";
pub(super) const ENTRY: &str = "IntentAIOps settings";

pub(super) fn hidden(group: &str) -> bool {
    group.split('/').any(|part| part == GROUP)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Host {
    connection_url: String,
    authentication: String,
    ssh_credential: Option<String>,
    ssh_private_key: Option<String>,
}

impl Drop for Host {
    fn drop(&mut self) {
        self.connection_url.zeroize();
        self.ssh_credential.zeroize();
        self.ssh_private_key.zeroize();
    }
}

impl Host {
    fn identity(&self) -> Option<&str> {
        self.ssh_private_key
            .as_deref()
            .filter(|key| !key.is_empty())
    }

    fn saved_credential(&self) -> Option<&str> {
        self.ssh_credential
            .as_deref()
            .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
    }

    fn target(&self) -> Result<(&str, &str, u16)> {
        let pattern = regex::Regex::new(
            r"\Assh://(?:(?<user>[A-Za-z0-9][A-Za-z0-9._-]*)@)?(?<host>[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9a-fA-F:]+\])(?::(?<port>[0-9]+))?/?\z",
        )?;
        let parts = pattern
            .captures(self.connection_url.split('?').next().unwrap_or_default())
            .context("Unsupported SSH address")?;
        let host = parts
            .name("host")
            .context("Missing SSH host")?
            .as_str()
            .trim_matches(['[', ']']);
        let user = parts.name("user").map_or("", |part| part.as_str());
        let port = parts
            .name("port")
            .map_or(Ok(22), |part| part.as_str().parse::<u16>())?;
        ensure!(port != 0, "Invalid SSH port");
        if host.contains(':') {
            host.parse::<std::net::Ipv6Addr>()
                .context("Invalid IPv6 host")?;
        }
        Ok((host, user, port))
    }

    fn identity_path(&self) -> Result<Option<String>> {
        let Some((_, query)) = self.connection_url.split_once('?') else {
            return Ok(None);
        };
        let Some(value) = query
            .split('&')
            .find_map(|item| item.strip_prefix("identity="))
        else {
            return Ok(None);
        };
        let mut bytes = Vec::with_capacity(value.len());
        let mut chars = value.bytes();
        while let Some(byte) = chars.next() {
            bytes.push(match byte {
                b'%' => {
                    let mut next_hex = || {
                        chars
                            .next()
                            .and_then(|b| char::from(b).to_digit(16))
                            .context("Invalid SSH identity path")
                    };
                    (next_hex()? * 16 + next_hex()?) as u8
                }
                b'+' => b' ',
                byte => byte,
            });
        }
        let path = String::from_utf8(bytes)?;
        ensure!(
            !path.is_empty() && !path.chars().any(char::is_control),
            "Invalid SSH identity path"
        );
        Ok(Some(path))
    }

    fn uses_host_key(&self) -> bool {
        self.authentication == "key"
            || (self.authentication != "password"
                && self
                    .connection_url
                    .split_once('?')
                    .is_some_and(|(_, query)| {
                        query.split('&').any(|item| item.starts_with("identity="))
                    }))
    }

    fn command(&self, socks: Option<u16>) -> Result<String> {
        ensure!(
            self.identity().is_none(),
            "Use the SSH receiver for a stored private key"
        );
        let (host, user, port) = self.target()?;
        let login = if user.is_empty() || user == "-" {
            String::new()
        } else {
            format!("-l {user} ")
        };
        let auth = if self.uses_host_key() {
            match self.identity_path()? {
                Some(path) => format!(
                    "-o IdentitiesOnly=yes -i '{}' ",
                    path.replace('\'', r"'\''")
                ),
                None => "-o IdentitiesOnly=yes ".to_owned(),
            }
        } else if self.authentication == "password" || self.ssh_credential.is_some() {
            "-o PreferredAuthentications=password -o PubkeyAuthentication=no ".to_owned()
        } else {
            String::new()
        };
        let tunnel = socks.map_or_else(String::new, |port| {
            format!("-N -o ExitOnForwardFailure=yes -D 127.0.0.1:{port} ")
        });
        Ok(format!(
            "ssh -o StrictHostKeyChecking=ask {auth}{tunnel}-p {port} {login}-- {host}"
        ))
    }
}

fn decode(value: &serde_json::Value) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(value.as_str().context("Invalid encrypted field")?)?)
}

fn decrypt(
    key: &aead::LessSafeKey,
    id: &str,
    value: &serde_json::Value,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        value["algorithm"] == "aes-256-gcm",
        "Unsupported IntentAIOps cipher"
    );
    let nonce = decode(&value["nonce"])?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid IntentAIOps nonce"))?;
    let mut bytes = Zeroizing::new(decode(&value["ciphertext"])?);
    let tag = decode(&value["tag"])?;
    ensure!(tag.len() == 16, "Invalid IntentAIOps tag");
    bytes.extend_from_slice(&tag);
    let size = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(format!("webminai:settings:v1:{id}")),
            bytes.as_mut_slice(),
        )
        .map_err(|_| anyhow::anyhow!("IntentAIOps authentication failed"))?
        .len();
    bytes.truncate(size);
    Ok(bytes)
}

struct HostVault {
    key: aead::LessSafeKey,
    settings: serde_json::Value,
    labels: Vec<String>,
}

impl HostVault {
    fn selected(&self, index: usize) -> Result<Zeroizing<Vec<u8>>> {
        let (id, entry) = self.settings["servers"]
            .as_object()
            .and_then(|servers| servers.iter().nth(index))
            .context("Unknown SSH host")?;
        decrypt(&self.key, id, &entry["secret"])
    }
}

fn hosts(
    path: &Path,
    password: &[u8],
    mut progress: impl FnMut(u8) -> Result<()>,
) -> Result<HostVault> {
    let mut input = Vec::new();
    std::fs::File::open(path)?
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut input)?;
    ensure!(
        input.len() <= 16 * 1024 * 1024,
        "IntentAIOps settings file is too large"
    );
    let settings: serde_json::Value = serde_json::from_slice(&input)?;
    ensure!(
        settings["format"] == "webminai-settings" && settings["version"] == 1,
        "Unsupported IntentAIOps settings"
    );
    progress(15)?;
    let kdf = &settings["kdf"];
    let salt = decode(&kdf["salt"])?;
    ensure!((16..=64).contains(&salt.len()), "Invalid IntentAIOps salt");
    let parameter = |name: &str, min: u32, max: u32| -> Result<u32> {
        kdf[name]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (min..=max).contains(n))
            .with_context(|| format!("Unsupported IntentAIOps parameter {name}"))
    };
    let mut secret = vault::Locked::<32>::new()?;
    match kdf["name"].as_str() {
        Some("argon2id") => {
            ensure!(
                kdf["version"] == 19 && kdf["outputLength"] == 32,
                "Unsupported Argon2 format"
            );
            let params = argon2::Params::new(
                parameter("memoryCost", 19456, 262144)?,
                parameter("timeCost", 2, 32)?,
                parameter("parallelization", 1, 16)?,
                Some(32),
            )
            .map_err(|_| anyhow::anyhow!("Invalid Argon2 parameters"))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password, &salt, &mut *secret)
                .map_err(|_| anyhow::anyhow!("IntentAIOps key derivation failed"))?;
        }
        Some("scrypt") => {
            let cost = parameter("cost", 16384, 1048576)?;
            let r = parameter("blockSize", 1, 32)?;
            let p = parameter("parallelization", 1, 16)?;
            ensure!(
                cost.is_power_of_two() && 128 * u64::from(cost) * u64::from(r) <= 256 * 1024 * 1024,
                "Unsupported scrypt cost"
            );
            let params = scrypt::Params::new(cost.ilog2() as u8, r, p, 32)
                .map_err(|_| anyhow::anyhow!("Invalid scrypt parameters"))?;
            scrypt::scrypt(password, &salt, &params, &mut *secret)
                .map_err(|_| anyhow::anyhow!("IntentAIOps key derivation failed"))?;
        }
        _ => bail!("Unsupported IntentAIOps key derivation"),
    }
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &*secret)
            .map_err(|_| anyhow::anyhow!("Cannot initialize IntentAIOps cipher"))?,
    );
    drop(secret);
    if let Some(verifier) = settings.get("vaultVerifier") {
        decrypt(
            &key,
            "webminai-settings:vault-verifier",
            &verifier["secret"],
        )?;
    }
    progress(75)?;
    let servers = settings["servers"]
        .as_object()
        .context("Missing IntentAIOps hosts")?;
    let mut labels = Vec::new();
    let mut last = 75;
    for (index, (id, entry)) in servers.iter().enumerate() {
        ensure!(!id.chars().any(char::is_control), "Invalid host label");
        let data = decrypt(&key, id, &entry["secret"])?;
        let host: Host = serde_json::from_slice(&data)
            .map_err(|_| anyhow::anyhow!("Invalid IntentAIOps host record"))?;
        labels.push(match host.target() {
            Ok((address, _, _)) if address != id => format!("{id}\n{address}"),
            _ => id.clone(),
        });
        let percent = 75 + (24 * (index + 1) / servers.len()) as u8;
        if percent != last {
            progress(percent)?;
            last = percent;
        }
    }
    Ok(HostVault {
        key,
        settings,
        labels,
    })
}

pub(super) fn read_worker() -> Result<()> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(3)
            .context("Missing settings file")?,
    );
    let mut input = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    let mut output = std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    let password = read_frame(&mut input)?;
    let result = hosts(&path, &password, |percent| {
        write_frame(&mut output, &[0xfe, percent])
    });
    drop(password);
    let vault = match result {
        Ok(vault) => vault,
        Err(error) => {
            let mut message = vec![0xff];
            write!(message, "{error:#}")?;
            return write_frame(&mut output, &message);
        }
    };
    write_frame(&mut output, &serde_json::to_vec(&vault.labels)?)?;
    let request = read_frame(&mut input)?;
    let index: usize = serde_json::from_slice(&request)?;
    let host: Host = serde_json::from_slice(&vault.selected(index)?)?;
    let mut response = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *response, &host)?;
    write_frame(&mut output, &response)
}

struct Picker {
    child: std::process::Child,
    labels: Vec<String>,
}

impl Drop for Picker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Picker {
    fn select(mut self, index: usize) -> Result<Host> {
        write_frame(
            &mut self.child.stdin.take().context("Missing host input")?,
            index.to_string().as_bytes(),
        )?;
        let frame = read_frame(
            self.child
                .stdout
                .as_mut()
                .context("Missing host response")?,
        )?;
        ensure!(self.child.wait()?.success(), "IntentAIOps worker stopped");
        Ok(serde_json::from_slice(&frame)?)
    }
}

fn unlock_settings(path: &Path, password: &[u8]) -> Result<Picker> {
    let mut child = worker_command()?
        .args(["--desktop", "intent-read"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let operation: Result<Vec<String>> = (|| {
        write_frame(
            child.stdin.as_mut().context("Missing IntentAIOps input")?,
            password,
        )?;
        let output = child
            .stdout
            .as_mut()
            .context("Missing IntentAIOps output")?;
        let fd = rustix::io::dup(output.as_fd())?;
        let frame = gtk::operation_progress(
            fd.as_fd(),
            c"Unlock IntentAIOps",
            "Unlocking settings",
            || read_frame(output),
        )?;
        Ok(serde_json::from_str(decode_payload(&frame)?)?)
    })();
    let mut picker = Picker {
        child,
        labels: Vec::new(),
    };
    picker.labels = operation?;
    Ok(picker)
}

pub(super) enum HostAction {
    Command(usize, Option<u16>),
    Password(usize),
    Browse,
}

pub(super) fn run(opened: &mut Option<Database>, window: &gtk::Dialog) -> Result<()> {
    ensure!(opened.is_some(), "Open a KeeRust database first");
    let config = limits::path()?.with_file_name("intentaiops-settings-path");
    let settings = std::fs::read(&config)
        .ok()
        .map(|b| PathBuf::from(std::ffi::OsString::from_vec(b)))
        .filter(|p| p.is_file())
        .or_else(|| {
            let home = PathBuf::from(std::env::var_os("HOME")?);
            [".intentaiops/settings.json", ".webminai/settings.json"]
                .iter()
                .map(|p| home.join(p))
                .find(|p| p.is_file())
        });
    let mut path = match settings {
        Some(path) => path,
        None => {
            let Some(path) = gtk::file(false, c"Open IntentAIOps settings", c"")? else {
                return Ok(());
            };
            path
        }
    };
    let (host, type_password, socks) = loop {
        let db = opened.as_ref().context("Open a KeeRust database first")?;
        ensure!(
            db.current(),
            "Reopen the KeeRust database before continuing"
        );
        let entry = db
            .rows
            .iter()
            .find(|(_, group, title, _)| hidden(group) && title == ENTRY)
            .map(|(index, _, _, _)| *index);
        let saved = entry
            .map(|index| db.invoke("copy", index, "Password"))
            .transpose()?;
        let hosts = match saved
            .as_ref()
            .map(|password| unlock_settings(&path, password))
        {
            Some(Ok(hosts)) => hosts,
            previous => {
                if gtk::idle_lock_pending() {
                    return Ok(());
                }
                let prompt = if previous.is_some() {
                    "Saved password did not open these settings. Enter the IntentAIOps password."
                } else {
                    "IntentAIOps settings password"
                };
                let Some(password) = gtk::secret(prompt)? else {
                    return Ok(());
                };
                let hosts = unlock_settings(&path, password.as_bytes())?;
                let raw = match entry {
                    Some(index) => db.invoke("intent-update", index, &password)?,
                    None => db.invoke("intent-save", 0, &password)?,
                };
                let mut updated = super::decode(&db.path, &raw)?;
                inherit_session(opened, &mut updated);
                *opened = Some(updated);
                hosts
            }
        };
        drop(saved);
        let dir = config.parent().context("Missing configuration directory")?;
        std::fs::create_dir_all(dir)?;
        let mut tempfile = tempfile::NamedTempFile::new_in(dir)?;
        tempfile.write_all(path.as_os_str().as_bytes())?;
        tempfile.persist(&config)?;
        let Some(action) = gtk::intent_host(&hosts.labels, &path)? else {
            return Ok(());
        };
        let (index, password, socks) = match action {
            HostAction::Command(index, socks) => (index, false, socks),
            HostAction::Password(index) => (index, true, None),
            HostAction::Browse => {
                drop(hosts);
                if let Some(selected) = gtk::file(false, c"Open IntentAIOps settings", c"")? {
                    path = selected;
                }
                continue;
            }
        };
        let host = hosts.select(index)?;
        break (host, password, socks);
    };
    if !type_password && host.identity().is_some() && !super::intent_handoff::ensure_receiver()? {
        return Ok(());
    }
    clipboard::restore()?;
    ensure!(
        clipboard::shared(),
        "Enable Auto-Type in Settings → Permissions"
    );
    if !type_password && let Some(key) = host.identity() {
        let (name, user, port) = host.target()?;
        let user = if user.is_empty() { "-" } else { user };
        let mut handoff = super::intent_handoff::Handoff::new(key)?;
        let proxy = socks.map_or_else(String::new, |port| format!(" {port}"));
        let command = handoff.command(&format!("{port} {user} {name}{proxy}"))?;
        drop(host);
        window.hide();
        gtk::intent_type(&command)?;
        handoff.start_wait();
        return gtk::await_intent_key(|| handoff.deliver());
    }
    let command;
    let entered;
    let text = if type_password {
        if let Some(saved) = host.saved_credential() {
            saved
        } else {
            let Some(value) = gtk::secret(
                "IntentAIOps has no saved SSH login credential for this host. Enter the password requested by SSH. KeeRust will type it once without saving it.",
            )?
            else {
                return Ok(());
            };
            entered = value;
            entered.as_str()
        }
    } else {
        command = host.command(socks)?;
        command.as_str()
    };
    ensure!(
        !text.is_empty() && !text.chars().any(char::is_control),
        "Enter a non-empty credential without control characters"
    );
    window.hide();
    gtk::intent_type(text)
}

#[cfg(test)]
#[test]
fn reads_intentaiops_fixture_and_rejects_shell_syntax() -> Result<()> {
    let path = Path::new("tests/data/intentaiops-ssh.json");
    assert!(hosts(path, b"incorrect vault password", |_| Ok(())).is_err());
    let vault = hosts(path, b"sample vault password", |_| Ok(()))?;
    assert_eq!(vault.labels, ["fixture\n127.0.0.1"]);
    assert!(vault.selected(1).is_err());
    let mut host: Host = serde_json::from_slice(&vault.selected(0)?)?;
    assert_eq!(host.ssh_credential.as_deref(), Some("sample SSH password"));
    assert!(
        host.command(None)?
            .ends_with("-p 2222 -l tester -- 127.0.0.1")
    );
    assert!(
        host.command(None)?
            .contains("PreferredAuthentications=password")
    );
    host.connection_url = "ssh://192.0.2.10".to_owned();
    host.authentication = "password".to_owned();
    let bare = host.command(None)?;
    assert_eq!(
        bare,
        "ssh -o StrictHostKeyChecking=ask -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 22 -- 192.0.2.10"
    );
    assert!(!bare.contains("-l -"));
    assert!(!bare.contains(" - -"));
    host.connection_url = "ssh://tester@127.0.0.1:2222".to_owned();
    assert!(
        host.command(Some(1080))?
            .contains("-N -o ExitOnForwardFailure=yes -D 127.0.0.1:1080")
    );
    assert!(!host.command(None)?.contains(" -D "));

    host.ssh_private_key = Some("stored test identity".to_owned());
    assert!(host.identity().is_some());
    assert!(host.command(None).is_err());
    let key_header = BASE64_STANDARD
        .encode(b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none-test-fixture-padding");
    host.ssh_private_key = Some(format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{key_header}\n-----END OPENSSH PRIVATE KEY-----"
    ));
    assert_eq!(host.saved_credential(), Some("sample SSH password"));
    host.ssh_private_key = Some("-----BEGIN ENCRYPTED PRIVATE KEY-----".to_owned());
    assert_eq!(host.saved_credential(), Some("sample SSH password"));
    host.ssh_private_key = None;
    host.authentication = "key".to_owned();
    host.connection_url =
        "ssh://tester@127.0.0.1?identity=%2Fhome%2Ftest%2Fssh%20key%27s".to_owned();
    assert!(
        host.command(None)?
            .contains(r"-i '/home/test/ssh key'\''s'")
    );
    assert!(!host.command(None)?.contains("PubkeyAuthentication=no"));

    host.connection_url = "ssh://tester@example.com;id".to_owned();
    assert!(host.command(None).is_err());
    assert!(hidden("Root/IntentAIOps SSH"));
    assert!(!hidden("Root/IntentAIOps SSH backups"));
    Ok(())
}
