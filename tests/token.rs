use anyhow::Result;
use keerust::{keys::*, vault::*};
#[derive(Default)]
struct Fake {
    seeds: Vec<Key>,
    opens: u8,
    fail: usize,
    fail_after: Option<usize>,
    touch: bool,
}
const SECRET: &[u8] = b"01234567890123456789";
impl Device for Fake {
    fn first(&mut self) -> Result<u32> {
        self.opens += 1;
        Ok(42)
    }
    fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
        if !block {
            assert_eq!(input[1..], [63; 63]);
            return if slot == 1 {
                Reply::Touch
            } else {
                Reply::Response([0; 20])
            };
        }
        assert_eq!(input[32..], [32; 32]);
        let seed = input[..32].try_into().unwrap();
        self.seeds.push(seed);
        if self.fail_after.is_some_and(|n| self.seeds.len() > n) {
            return Reply::Error;
        }
        if self.fail > 0 {
            self.fail -= 1;
            return Reply::Error;
        }
        if self.touch {
            return Reply::Touch;
        }
        Reply::Response(recovery(SECRET, &seed, slot == 1))
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
#[test]
fn vectors_and_retry() -> Result<()> {
    let seed = std::array::from_fn(|i| i as u8);
    let mut dev = Fake::default();
    assert_eq!(
        detect(&mut dev)?,
        [
            (1, "YubiKey[42] Challenge Response - Slot 1 - Press".into()),
            (
                2,
                "YubiKey[42] Challenge Response - Slot 2 - Passive".into()
            )
        ]
    );
    for (slot, raw, expected) in [
        (
            1,
            "4aa9197492275daf8bd111f4bc3dab1f25c477f9",
            "bf5292c9260aad04042a8cfc32c922d76cf3413ce481cbfa4278087fc89b7d85",
        ),
        (
            2,
            "954380591bc190fe29aeffb412b23b47da7fe1ed",
            "bf24418ef2ded2198f88ca8724d7324913262d48d07e92d4529082cb18b2cbc8",
        ),
    ] {
        assert_eq!(hex(&recovery(SECRET, &seed, slot == 1)), raw);
        dev.fail = 1;
        let k = Factors {
            token: Some((&mut dev, slot)),
            ..Default::default()
        }
        .final_key(&seed, &[1; 32])?;
        assert_eq!(hex(&*k), expected);
    }
    assert_eq!(dev.opens, 3);
    assert_eq!(dev.seeds.len(), 4);
    dev.touch = true;
    assert!(
        Factors {
            token: Some((&mut dev, 1)),
            ..Default::default()
        }
        .final_key(&seed, &[1; 32])
        .is_err()
    );
    Ok(())
}
#[test]
fn token_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.kdbx");
    let original = include_bytes!("data/Compressed.kdbx");
    for password in [None, Some("test")] {
        let mut dev = Fake::default();
        let mut f = Factors {
            password,
            file: password.map(|_| &b"fixture"[..]),
            rqkey: None,
            token: Some((&mut dev, 1)),
        };
        let mut old = Factors {
            password: Some(""),
            ..Default::default()
        };
        rekey(original, &mut old, &mut f, &path)?;
        let bytes = std::fs::read(&path)?;
        rewrite(&bytes, &mut f, &path, false, None)?;
        let saved = std::fs::read(&path)?;
        assert_eq!(inspect(&saved, &mut f)?.name, "Compressed");
        assert_eq!(dev.seeds[0], dev.seeds[1]);
        assert_ne!(dev.seeds[1], dev.seeds[2]);
        assert_eq!(dev.seeds[2], dev.seeds[3]);
        dev.fail = 2;
        assert!(
            rekey(
                original,
                &mut old,
                &mut Factors {
                    token: Some((&mut dev, 1)),
                    ..Default::default()
                },
                &path
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path)?, saved);
    }
    Ok(())
}
#[test]
fn component_order_and_slot_selection() -> Result<()> {
    let mut device = Fake::default();
    let mut w = keerust::ui::Window::sample();
    w.slots = detect(&mut device)?;
    for action in ["DatabaseOpen", "DatabaseNew", "ChangeMasterKey"] {
        w.dispatch(action);
        for (_, label) in &w.slots {
            assert!(w.render().contains(label));
        }
        w.dispatch("Cancel");
    }
    let combined = Factors {
        password: Some("test"),
        file: Some(b"fixture"),
        rqkey: None,
        token: Some((&mut device, 2)),
    };
    assert_eq!(
        hex(&*combined.transformed(&[0; 32], 1)?),
        "bd7c3cc705374999e6454d0086f3b033cc29dbe30ce885fec94b133ddc517064"
    );
    let token = Factors {
        token: Some((&mut device, 1)),
        ..Default::default()
    };
    assert_eq!(
        hex(&*token.transformed(&[0; 32], 1)?),
        "f0ed57d5f0daf34790d0db4325c6812c816a0d9496a903e120d43a3e45ad0265"
    );
    Ok(())
}

#[test]
fn rqdbx_keeps_slot_and_rechallenges() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = include_bytes!("data/Compressed.kdbx");
    for (slot, pw) in [(1, None), (2, Some("test"))] {
        let legacy = dir.path().join(format!("old-{slot}"));
        let path = dir.path().join(format!("new-{slot}.rqdbx"));
        let mut dev = Fake::default();
        let file = pw.map(|_| &b"fixture"[..]);
        let mut f = Factors {
            password: pw,
            file,
            rqkey: None,
            token: Some((&mut dev, slot)),
        };
        rekey(
            src,
            &mut Factors {
                password: Some(""),
                ..Default::default()
            },
            &mut f,
            &legacy,
        )?;
        let old = std::fs::read(&legacy)?;
        convert(&old, &mut f, &path, Format::Rqdbx, Memory::MiB64)?;
        let modern = std::fs::read(&path)?;
        assert_eq!(dev.seeds[0], dev.seeds[1]);
        assert_ne!(dev.seeds[1], dev.seeds[2]);
        assert_eq!(dev.seeds[2], dev.seeds[3]);
        assert!(modern.windows(32).any(|w| w == dev.seeds[2]));
        assert!(
            inspect(
                &modern,
                &mut Factors {
                    password: pw,
                    file,
                    rqkey: Some(rqkey_path(&path)),
                    token: Some((&mut dev, 3 - slot)),
                }
            )
            .is_err()
        );
        let back = dir.path().join(format!("back-{slot}"));
        convert(
            &modern,
            &mut Factors {
                password: pw,
                file,
                rqkey: Some(rqkey_path(&path)),
                token: Some((&mut dev, slot)),
            },
            &back,
            Format::Legacy,
            Memory::MiB64,
        )?;
        dev.fail = 2;
        assert!(
            rewrite(
                &modern,
                &mut Factors {
                    password: pw,
                    file,
                    rqkey: Some(rqkey_path(&path)),
                    token: Some((&mut dev, slot)),
                },
                &path,
                false,
                None
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path)?, modern);
        assert_eq!(std::fs::read(&legacy)?, old);
    }
    Ok(())
}

#[test]
fn indexed_edit_challenge_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("Samples");
    let mut token = Fake::default();
    let mut f = Factors {
        token: Some((&mut token, 2)),
        ..Default::default()
    };
    create_rqdbx(&mut f, &path, Memory::MiB64)?;
    add_entry_at(&path, &mut f, &[("Title", "one")])?;
    let before = std::fs::read(&path)?;
    let start = token.seeds.len();
    token.fail_after = Some(start + 2);
    let mut f = Factors {
        rqkey: Some(rqkey_path(&path)),
        token: Some((&mut token, 2)),
        ..Default::default()
    };
    assert!(
        edit_field_at(
            &path,
            &mut f,
            Edit {
                index: 0,
                field: "Title",
                value: "two"
            }
        )
        .is_err()
    );
    assert_eq!(before, std::fs::read(&path)?);
    assert_ne!(token.seeds[start], token.seeds[start + 1]);
    assert_eq!(token.seeds[start + 1], token.seeds[start + 2]);
    token.fail_after = None;
    assert_eq!(
        *read_field_at(
            &path,
            &mut Factors {
                rqkey: Some(rqkey_path(&path)),
                token: Some((&mut token, 2)),
                ..Default::default()
            },
            0,
            "Title"
        )?,
        "one"
    );
    Ok(())
}

#[test]
fn keepassx_xml_31_unlock_and_rekey() -> Result<()> {
    use std::cell::Cell;
    struct SlotTwo<'a>(&'a Cell<usize>);
    impl Device for SlotTwo<'_> {
        fn first(&mut self) -> Result<u32> {
            panic!("unexpected device retry")
        }
        fn send(&mut self, slot: u8, block: bool, input: &[u8; 64]) -> Reply {
            assert_eq!(slot, 2);
            assert!(block);
            assert_eq!(input[32..], [32; 32]);
            self.0.set(self.0.get() + 1);
            Reply::Response(recovery(&[2; 20], &input[..32].try_into().unwrap(), true))
        }
    }
    let data = include_bytes!("data/SlotTwoXml.kdbx");
    let key = include_bytes!("data/SlotTwoXml.key");
    let challenges = Cell::new(0);
    let mut token = SlotTwo(&challenges);
    let mut old = Factors {
        password: Some("päss Ω"),
        file: Some(key),
        rqkey: None,
        token: Some((&mut token, 2)),
    };
    assert_eq!(inspect(data, &mut old)?.name, "XML compatibility");
    assert_eq!(challenges.get(), 1);
    let mut invalid = *data;
    let offset = data.windows(3).position(|f| f == [6, 8, 0]).unwrap() + 3;
    for rounds in [0u64, 10_000_001, 0x1_0000_0003] {
        invalid[offset..offset + 8].copy_from_slice(&rounds.to_le_bytes());
        let err = inspect(&invalid, &mut old).unwrap_err().to_string();
        assert!(err.contains(&format!("AES transform rounds ({rounds})")));
    }
    assert_eq!(challenges.get(), 1);
    let mut earlier = *data;
    earlier[8..12].copy_from_slice(&0x30000u32.to_le_bytes());
    assert!(
        inspect(&earlier, &mut old)
            .unwrap_err()
            .to_string()
            .contains("Cannot verify")
    );
    old.password = Some("wrong");
    let message = inspect(data, &mut old).unwrap_err().to_string();
    assert!(message.contains("KeePassX XML compatibility also checked"));
    old.password = Some("päss Ω");
    let dir = tempfile::tempdir()?;
    let upgraded = dir.path().join("upgraded");
    convert(data, &mut old, &upgraded, Format::Rqdbx, Memory::MiB64)?;
    let modern = read_database(&upgraded)?;
    assert!(is_indexed(&modern));
    assert_eq!(inspect(&modern, &mut old)?.name, "XML compatibility");
    old.file = None;
    assert!(inspect(&modern, &mut old).is_err());
    old.file = Some(key);
    old.rqkey = None;
    let path = dir.path().join("test.kdbx");
    rewrite(data, &mut old, &path, false, None)?;
    assert_eq!(
        inspect(&read_database(&path)?, &mut old)?.name,
        "XML compatibility"
    );
    let mut replacement = Factors {
        password: Some("new test password"),
        file: Some(include_bytes!("data/FileKeyXml.key")),
        ..Default::default()
    };
    change_key(&path, &mut old, &mut replacement)?;
    let saved = read_database(&path)?;
    assert_eq!(inspect(&saved, &mut replacement)?.name, "XML compatibility");
    assert!(inspect(&saved, &mut old).is_err());
    Ok(())
}
