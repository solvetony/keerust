//! Optional acceleration for a warm, non-strict RQDBX worker.
use anyhow::{Context, Result, ensure};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};
use cudarc::{
    driver::{CudaContext, CudaFunction, CudaSlice, CudaStream, LaunchConfig, PushKernelArg, sys},
    nvrtc::Ptx,
};
use std::{
    cell::RefCell,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX: usize = 1024 * 1024;
const SIZES: [usize; 4] = [64 * 1024, 256 * 1024, 512 * 1024, 768 * 1024];

thread_local! {
    static WARM: RefCell<Option<Device>> = const { RefCell::new(None) };
}

struct Device {
    stream: Arc<CudaStream>,
    function: CudaFunction,
    key: CudaSlice<u8>,
    buffer: CudaSlice<u8>,
    host: Zeroizing<Vec<u8>>,
    threshold: usize,
}

impl Device {
    fn open() -> Result<Self> {
        // SAFETY: only probe for the system CUDA driver before loading symbols.
        ensure!(unsafe { sys::is_culib_present() }, "no NVIDIA driver");
        let ctx = CudaContext::new(0)?;
        let stream = ctx.default_stream();
        let module = ctx.load_module(Ptx::from_src(include_str!("cuda/chacha.ptx")))?;
        let function = module.load_function("chacha")?;
        Ok(Self {
            key: stream.alloc_zeros(44)?,
            buffer: stream.alloc_zeros(MAX + 64)?,
            host: Zeroizing::new(vec![0; MAX + 64]),
            stream,
            function,
            threshold: usize::MAX,
        })
    }

    fn apply(&mut self, key: &[u8; 44], offset: u64, data: &mut [u8]) -> Result<()> {
        ensure!(!data.is_empty() && data.len() <= MAX, "field size");
        let first = u32::try_from(offset / 64)?;
        let skip = (offset % 64) as usize;
        let count = u32::try_from((skip + data.len()).div_ceil(64))?;
        first
            .checked_add(count)
            .context("ChaCha20 stream exhausted")?;
        let n = count as usize * 64;
        let mut device = self.buffer.slice_mut(..n);
        let host = &mut self.host[..n];
        let run = (|| -> Result<()> {
            self.stream.memcpy_htod(key.as_slice(), &mut self.key)?;
            let mut args = self.stream.launch_builder(&self.function);
            args.arg(&mut device).arg(&self.key).arg(&first).arg(&count);
            // SAFETY: the embedded kernel writes count blocks of 64 bytes and reads 44 key bytes.
            unsafe {
                args.launch(LaunchConfig::for_num_elems(count))?;
            }
            self.stream.memcpy_dtoh(&device, host)?;
            Ok(())
        })();
        let wipe_key = self.stream.memset_zeros(&mut self.key);
        let wipe_buffer = self.stream.memset_zeros(&mut device);
        let sync = self.stream.synchronize();
        let result = run.and_then(|_| {
            wipe_key?;
            wipe_buffer?;
            sync?;
            for (v, k) in data.iter_mut().zip(&host[skip..]) {
                *v ^= k;
            }
            Ok(())
        });
        host.zeroize();
        result
    }
}

pub struct Calibration {
    pub name: String,
    pub samples: Vec<(usize, Duration, Duration)>,
    pub threshold: Option<usize>,
}

fn median(mut op: impl FnMut() -> Result<()>) -> Result<Duration> {
    let mut times = [Duration::ZERO; 15];
    for t in &mut times {
        let start = Instant::now();
        op()?;
        *t = start.elapsed();
    }
    times.sort_unstable();
    Ok(times[7])
}

/// Release this thread’s calibrated CUDA device and return to CPU processing.
pub fn disable() {
    WARM.with(|slot| slot.replace(None));
}

pub(crate) fn active() -> bool {
    WARM.with(|slot| slot.borrow().is_some())
}

/// Calibrate once before handling sensitive data on a long-lived, non-strict worker thread.
/// A missing device or failed startup check leaves the CPU path active.
///
/// # Errors
/// Returns an error if CUDA initialization, calibration or the CPU comparison fails.
pub fn prepare() -> Result<Calibration> {
    disable();
    let mut device = Device::open()?;
    let name = device.stream.context().name()?;
    let key = std::array::from_fn(|i| i as u8);
    let mut samples = Vec::new();
    let mut threshold = None;
    for size in SIZES {
        let mut cpu = ChaCha20::new_from_slices(&key[..32], &key[32..])
            .map_err(|_| anyhow::anyhow!("invalid calibration key or nonce length"))?;
        let mut a = vec![0x5a; size];
        let mut b = a.clone();
        let cpu_time = median(|| {
            cpu.seek(77u64);
            cpu.apply_keystream(&mut a);
            Ok(())
        })?;
        let gpu_time = median(|| device.apply(&key, 77, &mut b))?;
        ensure!(a == b, "CUDA self-test failed");
        if gpu_time.mul_f64(1.1) < cpu_time {
            threshold.get_or_insert(size);
        } else {
            threshold = None;
        }
        samples.push((size, cpu_time, gpu_time));
    }
    if let Some(size) = threshold {
        device.threshold = size;
        WARM.with(|slot| slot.replace(Some(device)));
    }
    Ok(Calibration {
        name,
        samples,
        threshold,
    })
}

pub(crate) fn apply(key: &[u8; 44], offset: u64, data: &mut [u8]) -> Result<bool> {
    if !(SIZES[0]..=MAX).contains(&data.len()) {
        return Ok(false);
    }
    WARM.with(|slot| {
        let mut warm = slot.borrow_mut();
        let Some(device) = warm.as_mut() else {
            return Ok(false);
        };
        if data.len() < device.threshold {
            return Ok(false);
        }
        if let Err(e) = device.apply(key, offset, data) {
            warm.take();
            return Err(e.context("CUDA operation aborted"));
        }
        Ok(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_worker_uses_cpu() -> Result<()> {
        assert!(!active());
        let mut data = vec![7; MAX];
        assert!(!apply(&[0; 44], 77, &mut data)?);
        assert!(data.iter().all(|&x| x == 7));
        Ok(())
    }

    #[test]
    #[ignore = "requires NVIDIA CUDA"]
    fn cuda_roundtrip() -> Result<()> {
        use crate::{
            keys::Factors,
            vault::{Edit, Format, Memory, convert, rewrite, visit},
        };
        let mut device = Device::open()?;
        device.threshold = SIZES[0];
        WARM.with(|slot| slot.replace(Some(device)));
        let mut data = vec![0; MAX];
        assert!(apply(&[0; 44], 63, &mut data)?);
        let mut cpu = ChaCha20::new_from_slices(&[0; 32], &[0; 12]).unwrap();
        cpu.seek(63u64);
        cpu.apply_keystream(&mut data);
        assert!(data.iter().all(|&x| x == 0));
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.rqdbx");
        let mut f = Factors {
            password: Some("masterpw"),
            ..Default::default()
        };
        convert(
            include_bytes!("../tests/data/ProtectedStrings.kdbx"),
            &mut f,
            &path,
            Format::Rqdbx,
            Memory::MiB64,
        )?;
        let value = "q".repeat(600 * 1024 + 3);
        rewrite(
            &std::fs::read(&path)?,
            &mut f,
            &path,
            false,
            Some(Edit {
                index: 0,
                field: "Password",
                value: &value,
            }),
        )?;
        let output = std::fs::read(path)?;
        for _ in 0..2 {
            let mut found = false;
            visit(&output, &mut f, |e| {
                found |= e.field("Password") == value;
                Ok(())
            })?;
            assert!(found);
            disable();
        }
        Ok(())
    }
}
