use anyhow::{Context, Result, ensure};
use rustix::{
    mm::{MlockAllFlags, mlockall},
    process::{Resource, getrlimit, setrlimit},
};

fn protect() -> Result<()> {
    let mut limit = getrlimit(Resource::Memlock);
    if limit.current != limit.maximum {
        limit.current = limit.maximum;
        setrlimit(Resource::Memlock, limit).context("Cannot raise the soft locked-memory limit")?;
    }
    // With MCL_FUTURE a smaller limit can break later allocations or stack growth.
    if let Some(max) = limit.maximum {
        ensure!(
            getrlimit(Resource::As)
                .current
                .is_some_and(|size| size <= max),
            "KeeRust skipped full-process locking because the address-space limit exceeds the memory-lock limit. Locking future allocations could make the application crash."
        );
    }
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT)
        .context("Linux could not lock KeeRust memory")
}

const COMMANDS: &str = r#"(
  set -e
  uid=$(id -u)
  user=$(id -un)
  if [ "$uid" = 0 ]; then echo "Run as the desktop user"; exit 1; fi
  limit=$(ulimit -Hl)
  if [ "$limit" = unlimited ] || [ "$limit" -ge 524288 ]; then
    echo "The hard limit is already at least 512 MiB"
    exit 0
  fi
  dir="/etc/systemd/system/user@$uid.service.d"
  pam="/etc/security/limits.d/90-keerust-$uid.conf"
  sudo mkdir -p "$dir"
  echo "$user - memlock 524288" | sudo tee "$pam"
  printf '[Service]\nLimitMEMLOCK=512M\n' |
    sudo tee "$dir/90-keerust.conf"
  sudo systemctl daemon-reload
)"#;

pub(super) const LAUNCH: &str = "flatpak run me.hda.KeeRust";
pub(super) const CHECK: &str =
    "ulimit -Hl\nflatpak run --command=sh me.hda.KeeRust -c 'ulimit -Hl'";
pub(super) const FULL: &str = r#"(
  set -eu
  mode=full
  uid=$(id -u)
  user=$(id -un)
  [ "$uid" != 0 ] || exit 1
  pam="/etc/security/limits.d/90-keerust-$uid.conf"
  unit="/etc/systemd/system/user@$uid.service.d/90-keerust.conf"
  [ -f "$pam" ] && [ -f "$unit" ] || exit 1
  case "$mode" in
    full) hard=unlimited; limit=512M:infinity ;;
    limited) hard=524288; limit=512M ;;
    *) exit 1 ;;
  esac
  printf '%s soft memlock 524288\n%s hard memlock %s\n' "$user" "$user" "$hard" | sudo tee "$pam"
  printf '[Service]\nLimitMEMLOCK=%s\n' "$limit" | sudo tee "$unit"
  sudo systemctl daemon-reload
)"#;

const RECOMMENDED: u64 = 512 * 1024 * 1024;

pub(super) fn commands() -> Option<&'static str> {
    getrlimit(Resource::Memlock)
        .maximum
        .filter(|n| *n < RECOMMENDED)
        .map(|_| COMMANDS)
}

fn guidance(limit: Option<u64>) -> &'static str {
    match limit {
        Some(n) if n < RECOMMENDED => {
            "The recommended limit is 512 MiB for Argon2 and attachment buffers. Run the commands below as the desktop user on Ubuntu, then restart the computer. This changes the limit for every process owned by that user."
        }
        Some(_) => {
            "The recommended 512 MiB minimum is active. No further change is required for targeted locking."
        }
        None => {
            "The memory-lock limit is already unlimited. Check the Linux error above before changing system settings."
        }
    }
}

pub(super) fn warning() -> Option<&'static str> {
    static WARNING: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    WARNING.get_or_init(|| {
        let error = protect().err()?;
        let current = getrlimit(Resource::Memlock).current;
        let limit = current.map_or_else(|| "unlimited".to_owned(), |n| {
            format!("{} KiB ({} MiB)", n / 1024, n / 1024 / 1024)
        });
        Some(format!(
            "Effective limit: {limit}\n{}\n\n{error:#}\n\nKey buffers still require locks. Other data may reach swap.",
            guidance(current)
        ))
    }).as_deref()
}

#[test]
fn guidance_tracks_effective_limit() {
    assert!(guidance(Some(8192 * 1024)).contains("recommended limit"));
    assert!(guidance(Some(524288 * 1024)).contains("minimum is active"));
    assert!(guidance(None).contains("already unlimited"));
}
