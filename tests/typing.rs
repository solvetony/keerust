use anyhow::Result;
use keerust::typing::*;
#[derive(Default)]
struct Fake {
    typed: String,
    delays: Vec<u16>,
    held: bool,
    stop: Option<usize>,
    why: Option<Stop>,
}
impl Keyboard for Fake {
    fn check(&self) -> Result<()> {
        if self.stop == Some(self.typed.len()) {
            anyhow::bail!("{:?}", self.why)
        }
        Ok(())
    }
    fn supports(&self, c: char) -> bool {
        c != '☠'
    }
    fn shift(&mut self, on: bool) {
        self.held = on
    }
    fn symbol(&mut self, c: char) -> Result<()> {
        assert_eq!(self.held, c.is_ascii_uppercase());
        self.typed.push(c);
        Ok(())
    }
    fn key(&mut self, k: &str) -> Result<()> {
        self.typed.push(match k {
            "enter" => '\n',
            "tab" => '\t',
            _ => '#',
        });
        Ok(())
    }
    fn delay(&mut self, d: u16) {
        self.delays.push(d)
    }
}
#[test]
fn original_sequences() -> Result<()> {
    let e = Target {
        title: "entry title",
        user: "myuser",
        password: "mypass",
        associations: &[
            ("custom window", "{username}association{password}"),
            ("//^REGEX3-([rd]\\d){2}$//", "regex3"),
        ],
        ..Default::default()
    };
    for (window, expected) in [
        ("", "myuser\tmypass\n"),
        ("custom window", "myuserassociationmypass"),
        ("REGEX3-R2D2", "regex3"),
    ] {
        let mut k = Fake::default();
        e.perform(e.sequence(window, false).unwrap(), &mut k)?;
        assert_eq!(k.typed, expected);
    }
    assert!(e.sequence("An Entry Title!", false).is_none());
    assert!(e.sequence("An Entry Title!", true).is_some());
    assert!(matches_window("Lorem reGEx1 ipsum", "//REGEX1//"));
    assert!(matches_window("Example - Browser", "ex*browser"));
    let e = Target {
        groups: &[(Some(true), "parent"), (Some(false), "")],
        ..e
    };
    assert_eq!(e.sequence("", false), Some("parent"));
    let mut k = Fake::default();
    e.perform("{Username}abc{PaSsWoRd}{DELAY 25}{TAB 2}ÖX", &mut k)?;
    assert_eq!(k.typed, "myuserabcmypass\t\tÖX");
    assert_eq!(k.delays, [25]);
    assert!(!k.held);
    Ok(())
}
#[test]
fn cancellation() {
    for why in [Stop::Focus, Stop::Permission, Stop::Lock, Stop::Incident] {
        let mut k = Fake {
            stop: Some(1),
            why: Some(why),
            ..Default::default()
        };
        let e = Target {
            password: "AB",
            ..Default::default()
        };
        assert!(e.perform("{password}{ENTER}", &mut k).is_err());
        assert_eq!(k.typed, "A");
        assert!(!k.held);
    }
    for bad in ["abc☠", "abc{TAB", "abc}", "abc{{ENTER}"] {
        let mut k = Fake::default();
        assert!(Target::default().perform(bad, &mut k).is_err());
        assert!(k.typed.is_empty());
    }
}
#[test]
fn wildcard_matcher() {
    for (title, p, expected) in [
        ("some text", "some text", true),
        ("some text", "no match text", false),
        ("some other text", "some*text", true),
        ("some other text", "differen*text", false),
        ("some text", "*text", true),
        ("some text", "*text something else", false),
        ("some text", "some*", true),
        ("some text", "some other*", false),
        ("some other text", "some*th*text", true),
        ("some other text", "some*abc*text", false),
        ("some text", "*", true),
        ("some text", "some t**t", true),
        ("SOME TEXT", "some t**t", true),
    ] {
        assert_eq!(matches_window(title, p), expected);
    }
}
#[test]
fn multiple_matches_require_choice() -> Result<()> {
    let items = [
        Target {
            title: "Example",
            password: "a",
            ..Default::default()
        },
        Target {
            title: "Example",
            user: "b",
            ..Default::default()
        },
    ];
    assert!(select(&items, "Example", true, None).is_err());
    assert_eq!(
        select(&items, "Example", true, Some(1))?,
        Some((1, "{USERNAME}{ENTER}"))
    );
    assert!(select(&items, "changed", true, Some(1)).is_err());
    assert!(select(&items, "unknown", true, None)?.is_none());
    Ok(())
}

#[test]
fn disabled_targets_refuse_direct_typing() {
    for target in [
        Target {
            disabled: true,
            ..Default::default()
        },
        Target {
            groups: &[(None, ""), (Some(false), "")],
            ..Default::default()
        },
    ] {
        let mut k = Fake::default();
        assert!(target.sequence("", false).is_none());
        assert!(target.perform("x{TAB}", &mut k).is_err());
        assert!(k.typed.is_empty());
    }
}
