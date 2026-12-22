use std::process::Command;

#[test]
fn bundled_license_notices() {
    for arg in ["--license", "--licenses"] {
        let result = Command::new(env!("CARGO_BIN_EXE_keerust"))
            .arg(arg)
            .output()
            .unwrap();
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains(env!("CARGO_PKG_LICENSE")));
        if arg == "--license" {
            assert_eq!(text, include_str!("../COPYING"));
        } else {
            for notice in [
                include_str!("../LICENSE.GPL-2"),
                include_str!("../LICENSE.GPL-3"),
                include_str!("data/COPYING"),
                "Pictogrammers",
                "ring 0.17.14",
                "dioxus ",
            ] {
                assert!(text.contains(notice));
            }
        }
    }
}
