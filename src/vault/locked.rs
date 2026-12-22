use anyhow::{Context, Result};
use std::{
    io::{self, BufRead, Read},
    ops::{Deref, DerefMut},
    ptr::NonNull,
};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Pages(NonNull<[u8]>);

#[cfg(target_os = "linux")]
fn available() -> usize {
    let Some(limit) = rustix::process::getrlimit(rustix::process::Resource::Memlock).current else {
        return usize::MAX;
    };
    let Some(used) = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmLck:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
    else {
        return 0;
    };
    // Leave headroom for mandatory keys and nested XML readers.
    limit.saturating_sub(used.saturating_add(512).saturating_mul(1024)) as usize
}

impl Pages {
    #[cfg(target_os = "linux")]
    fn allocate(len: usize, required: bool) -> Result<Self> {
        use rustix::mm::{Advice, MapFlags, ProtFlags, madvise, mlock, mmap_anonymous};
        // SAFETY: Private anonymous pages start zeroed and have no aliases.
        let ptr = unsafe {
            mmap_anonymous(
                std::ptr::null_mut(),
                len.max(1),
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }?;
        let bytes = NonNull::new(ptr.cast()).context("Null secure buffer")?;
        let buf = Self(NonNull::slice_from_raw_parts(bytes, len));
        // SAFETY: Operations cover only this mapping. Drop unmaps even on error.
        unsafe {
            madvise(ptr, len.max(1), Advice::LinuxDontDump)
                .context("Cannot exclude sensitive memory from dumps")?;
            if required {
                mlock(ptr, len).context(
                    "Cannot lock sensitive memory. Check the Linux locked-memory limit.",
                )?;
            } else {
                let n = len.min(available());
                if n != 0 {
                    let _ = mlock(ptr, n);
                }
            }
        }
        Ok(buf)
    }

    #[cfg(not(target_os = "linux"))]
    fn allocate(_: usize, _: bool) -> Result<Self> {
        anyhow::bail!("Locked vault memory requires Linux")
    }

    pub(super) fn required(len: usize) -> Result<Self> {
        Self::allocate(len, true)
    }

    pub(super) fn scratch(len: usize) -> Result<Self> {
        Self::allocate(len, false)
    }
}

impl Deref for Pages {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: The mapping is initialized and lives for the full borrow.
        unsafe { self.0.as_ref() }
    }
}
impl DerefMut for Pages {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: The non-cloneable owner holds the only mutable access.
        unsafe { self.0.as_mut() }
    }
}
impl Drop for Pages {
    fn drop(&mut self) {
        self.deref_mut().zeroize();
        #[cfg(target_os = "linux")]
        // SAFETY: Unmapping the original region releases the lock after wiping.
        unsafe {
            let _ = rustix::mm::munmap(self.0.as_ptr().cast(), self.len().max(1));
        }
    }
}

pub struct Locked<const N: usize>(Pages);
// SAFETY: Locked uniquely owns its private mapping. Moving the owner does not move or alias it.
unsafe impl<const N: usize> Send for Locked<N> {}

impl<const N: usize> Locked<N> {
    pub fn new() -> Result<Self> {
        Ok(Self(Pages::allocate(N, true)?))
    }
    pub(super) fn copy(bytes: Zeroizing<[u8; N]>) -> Result<Self> {
        let mut buf = Self::new()?;
        buf.copy_from_slice(&*bytes);
        Ok(buf)
    }

    pub(super) fn random() -> Result<Self> {
        let mut buf = Self::new()?;
        rand::fill(buf.as_mut_slice());
        Ok(buf)
    }
}

impl<const N: usize> Deref for Locked<N> {
    type Target = [u8; N];
    fn deref(&self) -> &Self::Target {
        self.0.deref().try_into().expect("fixed mapping length")
    }
}
impl<const N: usize> DerefMut for Locked<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.deref_mut().try_into().expect("fixed mapping length")
    }
}

pub(super) struct PlainReader<R> {
    input: R,
    buf: Locked<8192>,
    pos: usize,
    end: usize,
}

impl<R> PlainReader<R> {
    pub(super) fn new(input: R) -> Result<Self> {
        Ok(Self {
            input,
            buf: Locked::new()?,
            pos: 0,
            end: 0,
        })
    }
}

impl<R: Read> BufRead for PlainReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.end {
            self.end = self.input.read(&mut *self.buf)?;
            self.pos = 0;
        }
        Ok(&self.buf[self.pos..self.end])
    }

    fn consume(&mut self, n: usize) {
        self.buf[self.pos..self.pos + n].zeroize();
        self.pos += n;
    }
}

impl<R: Read> Read for PlainReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(out)?;
        self.consume(n);
        Ok(n)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rustix::process::{Resource, Rlimit, setrlimit};

    #[test]
    fn locked_reader_wipes_consumed_bytes() -> Result<()> {
        let mut reader = PlainReader::new(b"sample".as_slice())?;
        assert_eq!(reader.fill_buf()?, b"sample");
        let addr = reader.buf.as_ptr() as usize;
        let maps = std::fs::read_to_string("/proc/self/smaps")?;
        let mut found = false;
        for line in maps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                if found {
                    for flag in ["lo", "dd"] {
                        assert!(flags.split_whitespace().any(|f| f == flag));
                    }
                    break;
                }
            } else if let Some((start, end)) = line
                .split_whitespace()
                .next()
                .and_then(|s| s.split_once('-'))
            {
                found = (usize::from_str_radix(start, 16)?..usize::from_str_radix(end, 16)?)
                    .contains(&addr);
            }
        }
        assert!(found);
        reader.consume(3);
        assert_eq!(&reader.buf[..6], b"\0\0\0ple");
        assert_eq!(reader.fill_buf()?, b"ple");
        Ok(())
    }

    #[test]
    fn scratch_reserves_room_for_keys() -> Result<()> {
        if std::env::var_os("KEERUST_TEST_SMALL_LOCK").is_none() {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "vault::locked::tests::scratch_reserves_room_for_keys",
                ])
                .env("KEERUST_TEST_SMALL_LOCK", "1")
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let size = 1024 * 1024;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(size),
                maximum: Some(size),
            },
        )?;
        let before = available();
        assert_eq!(before, 512 * 1024);
        let workspace = Pages::scratch(2 * 1024 * 1024)?;
        assert_eq!(available(), 0);
        let _key = Locked::<32>::random()?;
        drop(workspace);
        assert!(available() > 0);
        Ok(())
    }

    #[test]
    fn lock_denial_stops_conversion() -> Result<()> {
        if std::env::var_os("KEERUST_TEST_NO_LOCK").is_none() {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "vault::locked::tests::lock_denial_stops_conversion",
                ])
                .env("KEERUST_TEST_NO_LOCK", "1")
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        use crate::{
            keys::Factors,
            vault::{Format, Memory, convert},
        };
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )?;
        let dir = tempfile::tempdir()?;
        let mut factors = Factors {
            password: Some(""),
            ..Default::default()
        };
        let error = convert(
            include_bytes!("../../tests/data/Compressed.kdbx"),
            &mut factors,
            &dir.path().join("output"),
            Format::Rqdbx,
            Memory::MiB64,
        )
        .err()
        .context("Conversion succeeded without locks")?;
        assert!(
            error.to_string().contains("Cannot lock sensitive memory"),
            "{error}"
        );
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }
}
