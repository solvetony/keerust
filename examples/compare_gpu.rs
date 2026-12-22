use anyhow::{Result, ensure};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{hint::black_box, time::Instant};
use zeroize::Zeroizing;

const SIZES: [usize; 4] = [32, 4096, 65536, 1048576];

fn cpu_field(bytes: &mut [u8]) {
    let mut cipher = ChaCha20::new(&[7; 32].into(), &[9; 12].into());
    cipher.apply_keystream(bytes);
}

fn measure(n: usize, mut f: impl FnMut()) -> f64 {
    f();
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed());
    }
    times.sort_unstable();
    times[n / 2].as_secs_f64() * 1e6
}

fn main() -> Result<()> {
    if !std::env::args().any(|a| a == "--cpu-only") {
        let start = Instant::now();
        match keerust::gpu::prepare() {
            Ok(check) => {
                println!("{} calibrated in {:?}", check.name, start.elapsed());
                for (size, cpu, gpu) in check.samples {
                    println!("{} KiB CPU {cpu:?} CUDA {gpu:?}", size / 1024);
                }
                println!("CUDA threshold in bytes {:?}", check.threshold);
            }
            Err(e) => println!("CPU fallback ({e:#})"),
        }
    }
    for size in SIZES {
        let mut bytes = vec![0x5a; size];
        let cpu = measure(31, || cpu_field(black_box(&mut bytes)));
        println!("{size} B CPU {cpu:.3} us");
    }
    let block = vec![0x5a; 1024 * 1024];
    let mac = measure(31, || {
        let mut h = Hmac::<Sha256>::new_from_slice(&[7; 64]).unwrap();
        h.update(black_box(&block));
        black_box(h.finalize());
    });
    println!("CPU HMAC-SHA-256 1 MiB: {mac:.1} us");
    // Public Argon2id vectors independently checked with libargon2 and CUDA.
    for (memory, expected) in [
        (
            64,
            "c92ddb9367464ff3ec717945e3e363c96dda7ea96c1113b3e3fdd784766ca1e7",
        ),
        (
            128,
            "48572a5e41a5a392917a342b43d1c987c70c72fa02dffa2f77a2f372490baa99",
        ),
        (
            256,
            "e12f7328466a56904cf1ba83653ecb4d8503d22f3f608ab09222d8d77034afaa",
        ),
    ] {
        let params = Params::new(memory * 1024, 3, 4, Some(32)).unwrap();
        let blocks = params.block_count();
        let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0; 32];
        let cpu = measure(5, || {
            let mut workspace = Zeroizing::new(vec![Block::default(); blocks]);
            kdf.hash_password_into_with_memory(&[7; 32], &[9; 32], &mut out, &mut *workspace)
                .unwrap();
            black_box(out);
        });
        let hex: String = out.iter().map(|v| format!("{v:02x}")).collect();
        ensure!(hex == expected, "Argon2id vector mismatch for {memory} MiB");
        println!(
            "CPU Argon2id {memory:3} MiB including workspace wipe: {:.1} ms",
            cpu / 1000.
        );
    }
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("sample.rqdbx");
    let mut factors = keerust::keys::Factors {
        password: Some("masterpw"),
        ..Default::default()
    };
    keerust::vault::convert(
        include_bytes!("../tests/data/ProtectedStrings.kdbx"),
        &mut factors,
        &path,
        keerust::vault::Format::Rqdbx,
        keerust::vault::Memory::default(),
    )?;

    let data = std::fs::read(path)?;
    let open = measure(3, || {
        let info = keerust::vault::inspect(&data, &mut factors).unwrap();
        assert_eq!(info.entries, 1);
    });
    println!(
        "CPU fixture open (256 MiB, 4 lanes): {:.1} ms",
        open / 1000.
    );
    Ok(())
}
