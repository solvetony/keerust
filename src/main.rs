#![cfg_attr(not(test), warn(clippy::unwrap_used))]

#[cfg(feature = "desktop")]
mod desktop;
use keerust::ui::Window;

#[cfg(target_os = "linux")]
fn harden_process() -> anyhow::Result<()> {
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, getrlimit, set_dumpable_behavior,
        setrlimit,
    };
    rustix::thread::set_no_new_privs(true)?;
    anyhow::ensure!(rustix::thread::no_new_privs()?, "no_new_privs unavailable");
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    let limit = getrlimit(Resource::Core);
    anyhow::ensure!(
        dumpable_behavior()? == DumpableBehavior::NotDumpable
            && limit.current == Some(0)
            && limit.maximum == Some(0),
        "core dump protections unavailable"
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    harden_process()?;
    let mut args = std::env::args().skip(1).peekable();
    if args.next_if_eq("--license").is_some() {
        print!("{}", include_str!("../COPYING"));
        return Ok(());
    }
    if args.next_if_eq("--licenses").is_some() {
        for notice in [
            include_str!("../COPYING"),
            include_str!("../LICENSE.GPL-2"),
            include_str!("../LICENSE.GPL-3"),
            keerust::icons::LICENSES,
            include_str!("../licenses/native/libykpers-1-1.txt"),
            include_str!("../licenses/native/libyubikey0.txt"),
            include_str!("../licenses/native/libjson-c5.txt"),
            include_str!("../licenses/native/libusb-1.0-0.txt"),
            include_str!("../licenses/native/LGPL-2.1"),
            include_str!("../tests/data/COPYING"),
            include_str!("../tests/data/README.md"),
            include_str!("../licenses/DEPENDENCIES.txt"),
        ] {
            println!("{notice}");
        }
        return Ok(());
    }
    if args.next_if_eq("--icon-licenses").is_some() {
        print!("{}", keerust::icons::LICENSES);
        return Ok(());
    }
    #[cfg(not(feature = "desktop"))]
    anyhow::ensure!(
        args.peek().is_none_or(|a| a != "--desktop"),
        "rebuild with --features desktop"
    );
    #[cfg(feature = "desktop")]
    if args.peek().is_none() || args.next_if_eq("--desktop").is_some() {
        return desktop::run(args.next());
    }
    if args.next_if_eq("--gpu-check").is_some() {
        let start = std::time::Instant::now();
        match keerust::gpu::prepare() {
            Ok(check) => {
                println!("{} • calibrated in {:?}", check.name, start.elapsed());
                for (size, cpu, gpu) in check.samples {
                    println!("{} KiB  CPU {cpu:?}  CUDA {gpu:?}", size / 1024);
                }
                match check.threshold {
                    Some(n) => println!("Warm CUDA eligible from {} KiB", n / 1024),
                    None => println!("CPU selected for all fields"),
                }
            }
            Err(e) => println!("CPU fallback ({e:#})"),
        }
        return Ok(());
    }
    let mut window = if args.next_if_eq("--sample").is_some() {
        Window::sample()
    } else {
        Window::default()
    };
    for command in args {
        window.dispatch(&command)
    }
    println!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'\"><title>KeeRust</title></head><body>{}</body></html>",
        window.render()
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_process_policy() -> anyhow::Result<()> {
    harden_process()
}
