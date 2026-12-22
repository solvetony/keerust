use super::*;
use crate::typing::{Keyboard, symbol};
use anyhow::Context;

struct Protected {
    temporary: Option<Locked<64>>,
    offset: u64,
    bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    User,
    Password,
    Tab,
    Delay(u16),
}
fn parse(seq: &str) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    let mut rest = seq;
    let mut delay = 0u32;
    while !rest.is_empty() {
        let (token, next) = rest
            .strip_prefix('{')
            .and_then(|s| s.split_once('}'))
            .context("Expected a braced Auto-Type token")?;
        rest = next;
        let token = token.to_ascii_uppercase();
        let (name, arg) = token
            .split_once(' ')
            .map_or((token.as_str(), None), |(n, v)| (n, Some(v)));
        match name {
            "USERNAME" | "PASSWORD" if arg.is_none() => steps.push(if name == "USERNAME" {
                Step::User
            } else {
                Step::Password
            }),
            "TAB" => {
                let n = arg.unwrap_or("1").parse::<usize>()?;
                ensure!((1..=10).contains(&n), "Tab repeat limit");
                steps.extend(std::iter::repeat_n(Step::Tab, n));
            }
            "DELAY" => {
                let n = arg.context("Missing delay")?.parse::<u16>()?;
                delay += u32::from(n);
                ensure!(n <= 2000 && delay <= 5000, "Delay limit");
                steps.push(Step::Delay(n));
            }
            _ => bail!("Unsupported Auto-Type token"),
        }
        ensure!(steps.len() <= 32, "Sequence too long");
    }
    ensure!(
        steps.contains(&Step::User) || steps.contains(&Step::Password),
        "Missing login field"
    );
    Ok(steps)
}

#[derive(Default)]
pub(super) struct Login {
    index: usize,
    groups: Vec<(usize, bool)>,
    steps: Vec<Step>,
    offset: u64,
    user: Option<Protected>,
    password: Option<Protected>,
    pub(super) cipher: Option<FieldCipher>,
}

impl Login {
    pub(super) fn enter_group(&mut self, start: usize) {
        self.groups.push((start, true));
    }

    pub(super) fn group_setting(&mut self, value: &str) -> Result<()> {
        let (_, enabled) = self.groups.last_mut().context("missing group")?;
        *enabled &= value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("null");
        Ok(())
    }

    pub(super) fn leave_group(&mut self, end: usize) -> Result<()> {
        let (start, enabled) = self.groups.pop().context("missing group")?;
        ensure!(
            enabled || !(start..end).contains(&self.index),
            "group Auto-Type disabled"
        );
        Ok(())
    }

    pub(super) fn record(
        &mut self,
        field: Option<&str>,
        value: &str,
        protected: bool,
    ) -> Result<()> {
        let selected = match field {
            Some("UserName") if self.steps.contains(&Step::User) => Some(&mut self.user),
            Some("Password") if self.steps.contains(&Step::Password) => Some(&mut self.password),
            _ => None,
        };
        if !protected {
            if let Some(slot) = selected {
                ensure!(
                    slot.is_none() && !value.is_empty(),
                    "duplicate or empty login field"
                );
                // Keep only ciphertext while waiting for portal approval and focus.
                let seed = Locked::<64>::random()?;
                let mut stream = rqdbx::cipher(&*seed);
                let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
                for chunk in value.as_bytes().chunks(4) {
                    let start = bytes.len();
                    bytes.extend_from_slice(chunk);
                    stream.apply(&mut bytes[start..])?;
                }
                *slot = Some(Protected {
                    temporary: Some(seed),
                    offset: 0,
                    bytes,
                });
            }
            return Ok(());
        }
        let bytes = Zeroizing::new(B64.decode(value.trim())?);
        let offset = self.offset;
        self.offset += bytes.len() as u64;
        if let Some(slot) = selected {
            ensure!(
                slot.is_none() && !bytes.is_empty(),
                "duplicate or empty login field"
            );
            *slot = Some(Protected {
                temporary: None,
                offset,
                bytes,
            });
        }
        Ok(())
    }

    pub(super) fn selected(&self, index: usize) -> bool {
        self.index == index
    }

    fn perform(self, keyboard: &mut impl Keyboard) -> Result<()> {
        let mut cipher = self.cipher.context("incomplete scan")?;
        for emit in [false, true] {
            if emit {
                keyboard.before_typing()?;
            }
            for step in &self.steps {
                keyboard.check()?;
                match step {
                    Step::User => self.user.as_ref().context("missing username")?.process(
                        &mut cipher,
                        keyboard,
                        emit,
                    )?,
                    Step::Password => self
                        .password
                        .as_ref()
                        .context("missing password")?
                        .process(&mut cipher, keyboard, emit)?,
                    Step::Tab if emit => {
                        keyboard.key("tab")?;
                        keyboard.delay(40);
                    }
                    Step::Delay(ms) if emit => keyboard.delay(*ms),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

impl Protected {
    fn process(
        &self,
        cipher: &mut FieldCipher,
        keyboard: &mut impl Keyboard,
        emit: bool,
    ) -> Result<()> {
        let mut temporary = self.temporary.as_ref().map(|seed| rqdbx::cipher(&**seed));
        let cipher = temporary.as_mut().unwrap_or(cipher);
        match cipher {
            FieldCipher::Legacy(cpu) => cpu.try_seek(self.offset),
            FieldCipher::Modern { cpu, .. } => cpu.try_seek(self.offset),
        }
        .map_err(|_| anyhow::anyhow!("invalid field offset"))?;
        let mut scratch = Zeroizing::new([0u8; 4]);
        let mut used = 0;
        for &byte in self.bytes.iter() {
            if used == 0 {
                keyboard.check()?;
            }
            scratch[used] = byte;
            cipher.apply(&mut scratch[used..=used])?;
            used += 1;
            let scalar = match std::str::from_utf8(&scratch[..used]) {
                Ok(s) => Zeroizing::new(s.chars().next().context("empty UTF-8 scalar")?),
                Err(e) if e.error_len().is_none() && used < 4 => continue,
                Err(_) => bail!("invalid protected UTF-8"),
            };
            scratch.zeroize();
            used = 0;
            ensure!(!scalar.is_control(), "control character in login");
            symbol(keyboard, *scalar, emit)?;
            drop(scalar);
            if emit {
                keyboard.delay(40);
            }
        }
        ensure!(used == 0, "truncated protected UTF-8");
        Ok(())
    }
}

pub fn type_login(
    data: &[u8],
    factors: &mut Factors,
    index: usize,
    include_password: bool,
    keyboard: &mut impl Keyboard,
) -> Result<()> {
    type_sequence(
        data,
        factors,
        index,
        if include_password {
            "{USERNAME}{TAB}{PASSWORD}"
        } else {
            "{USERNAME}"
        },
        keyboard,
    )
}
pub fn type_sequence(
    data: &[u8],
    factors: &mut Factors,
    index: usize,
    seq: &str,
    keyboard: &mut impl Keyboard,
) -> Result<()> {
    keyboard.check()?;
    let mut login = Login {
        index,
        steps: parse(seq)?,
        ..Default::default()
    };
    {
        let db = Vault::open(data, factors)?;
        if let Some(store) = db.indexed {
            login.index = 0;
            let mut reader = store.reader(Some(index))?;
            let inner = rqdbx::inner(&mut reader, |_, _| Ok(()))?;
            let info = scan_xml(
                reader,
                None,
                inner,
                Mode::Login(&mut login),
                |_| Ok(()),
                std::io::sink(),
                None,
            )?;
            ensure!(info.entries == 1, "entry missing");
        } else {
            let info = db.scan_mode(Mode::Login(&mut login), |_| Ok(()), std::io::sink(), None)?;
            ensure!(index < info.entries, "entry missing");
        }
    }
    login.perform(keyboard)
}

pub fn type_sample_login(include_password: bool, keyboard: &mut impl Keyboard) -> Result<()> {
    let mut sample_key = tempfile::NamedTempFile::new()?;
    sample_key.write_all(include_bytes!("../../tests/data/Login.rqkey"))?;
    type_login(
        include_bytes!("../../tests/data/Login.rqdbx"),
        &mut Factors {
            rqkey: Some(sample_key.path().to_owned()),
            password: Some("masterpw"),
            ..Default::default()
        },
        0,
        include_password,
        keyboard,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Sink {
        events: String,
        stop_at_tab: bool,
    }
    impl Keyboard for Sink {
        fn check(&self) -> Result<()> {
            ensure!(
                !self.stop_at_tab || !self.events.ends_with('\t'),
                "cancelled"
            );
            Ok(())
        }
        fn supports(&self, c: char) -> bool {
            c != '☠'
        }
        fn shift(&mut self, _: bool) {}
        fn symbol(&mut self, c: char) -> Result<()> {
            self.events.push(c);
            Ok(())
        }
        fn key(&mut self, k: &str) -> Result<()> {
            assert_eq!(k, "tab");
            self.events.push('\t');
            Ok(())
        }
        fn delay(&mut self, _: u16) {}
    }

    #[test]
    fn plaintext_login() -> Result<()> {
        for protect_password in [true, false] {
            let mut login = Login {
                steps: parse("{USERNAME}{TAB}{PASSWORD}")?,
                cipher: Some(rqdbx::cipher(&[3; 64])),
                ..Default::default()
            };
            login.record(Some("UserName"), "Tést", false)?;
            let mut bytes = b"demo".to_vec();
            rqdbx::cipher(&[3; 64]).apply(&mut bytes)?;
            let encoded = B64.encode(bytes);
            login.record(
                Some("Password"),
                if protect_password { &encoded } else { "demo" },
                protect_password,
            )?;
            let mut sink = Sink::default();
            login.perform(&mut sink)?;
            assert_eq!(sink.events, "Tést\tdemo");
        }
        Ok(())
    }

    #[test]
    fn custom_login() -> Result<()> {
        let mut sink = Sink::default();
        type_sequence(
            MODERN,
            &mut password(),
            1,
            "{PASSWORD}{TAB 2}{DELAY 30}{USERNAME}",
            &mut sink,
        )?;
        assert_eq!(sink.events, "合🙂\t\tTést🔑");
        for seq in [
            "{PASSWORD}{ENTER}",
            "{TAB 99}",
            "{USERNAME}{DELAY 60000}",
            "literal",
            "",
        ] {
            assert!(parse(seq).is_err());
        }
        Ok(())
    }
    const LEGACY: &[u8] = include_bytes!("../../tests/data/Login.kdbx");
    const MODERN: &[u8] = include_bytes!("../../tests/data/Login.rqdbx");

    fn password() -> Factors<'static> {
        Factors {
            rqkey: Some("tests/data/Login.rqkey".into()),
            password: Some("masterpw"),
            ..Default::default()
        }
    }

    #[test]
    fn selected_only() -> Result<()> {
        for data in [LEGACY, MODERN] {
            let mut sink = Sink::default();
            type_login(data, &mut password(), 1, true, &mut sink)?;
            assert_eq!(sink.events, "Tést🔑\t合🙂");
            sink.events.clear();
            type_login(data, &mut password(), 2, false, &mut sink)?;
            assert_eq!(sink.events, "third");
            sink.events.clear();
            assert!(type_login(data, &mut password(), 2, true, &mut sink).is_err());
            assert!(sink.events.is_empty());
        }
        Ok(())
    }

    #[test]
    fn no_partial_output() -> Result<()> {
        let mut sink = Sink::default();
        let mut damaged = MODERN.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(type_login(&damaged, &mut password(), 0, true, &mut sink).is_err());
        assert!(sink.events.is_empty());
        type_login(
            include_bytes!("../../tests/data/ProtectedStrings.kdbx"),
            &mut password(),
            0,
            true,
            &mut sink,
        )?;
        assert_eq!(sink.events, "Protected User Name\tProtectedPassword");
        sink.events.clear();
        sink.stop_at_tab = true;
        assert!(type_sample_login(true, &mut sink).is_err());
        assert_eq!(sink.events, "keerust\t");
        Ok(())
    }

    #[test]
    fn unrelated_protected_bytes_are_not_decoded() -> Result<()> {
        let mut encrypt = salsa(&[0; 32]);
        let mut field = |key: &str, bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            encrypt.apply_keystream(&mut bytes);
            format!(
                r#"<String><Key>{key}</Key><Value Protected="True">{}</Value></String>"#,
                B64.encode(bytes)
            )
        };
        let id = "<UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>";
        let xml = format!(
            "<KeePassFile><Root><Group>{id}<Entry>{id}{}</Entry><Entry>{id}<History><Entry>{id}{}</Entry></History>{}{}{}</Entry></Group></Root></KeePassFile>",
            field("Password", &[255]),
            field("Password", &[254]),
            field("UserName", b"u"),
            field("Notes", &[255]),
            field("Password", b"p")
        );
        assert!(inspect_xml(xml.as_bytes(), true).is_err());
        for blocked in [
            xml.replace("</Group>", "<EnableAutoType>False</EnableAutoType></Group>"),
            xml.replace(
                "</History>",
                "</History><AutoType><Enabled>False</Enabled></AutoType>",
            ),
        ] {
            let mut login = Login {
                index: 1,
                steps: parse("{USERNAME}{TAB}{PASSWORD}")?,
                ..Default::default()
            };
            assert!(
                scan_xml(
                    blocked.as_bytes(),
                    None,
                    Inner::legacy(&[0; 32]),
                    Mode::Login(&mut login),
                    |_| Ok(()),
                    std::io::sink(),
                    None
                )
                .is_err()
            );
            assert!(login.cipher.is_none());
        }
        let mut login = Login {
            index: 1,
            steps: parse("{USERNAME}{TAB}{PASSWORD}")?,
            ..Default::default()
        };
        scan_xml(
            xml.as_bytes(),
            None,
            Inner::legacy(&[0; 32]),
            Mode::Login(&mut login),
            |e| {
                assert!(e.fields.is_empty());
                Ok(())
            },
            std::io::sink(),
            None,
        )?;
        let mut sink = Sink::default();
        login.perform(&mut sink)?;
        assert_eq!(sink.events, "u\tp");
        Ok(())
    }
}
