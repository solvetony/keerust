fn main() {
    #[cfg(feature = "desktop")]
    {
        println!("cargo:rerun-if-env-changed=KEERUST_RECEIVER_BINARY");
        let receiver = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"))
            .join("keerust-ssh-receiver");
        if let Some(path) = std::env::var_os("KEERUST_RECEIVER_BINARY") {
            println!(
                "cargo:rerun-if-changed={}",
                std::path::Path::new(&path).display()
            );
            std::fs::copy(path, receiver).expect("copy bundled SSH receiver");
        } else {
            std::fs::write(receiver, []).expect("initialize SSH receiver resource");
        }
        println!("cargo:rerun-if-changed=src/desktop/portal.c");
        println!("cargo:rerun-if-changed=src/desktop/usb.c");
        println!("cargo:rustc-link-lib=usb-1.0");
        let gio = pkg_config::probe_library("gio-2.0").expect("install libglib2.0-dev");
        cc::Build::new()
            .includes(gio.include_paths)
            .file("src/desktop/portal.c")
            .file("src/desktop/usb.c")
            .compile("portal");
    }
}
