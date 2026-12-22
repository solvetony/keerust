use anyhow::{Result, bail, ensure};
use regex::RegexBuilder;

pub fn matches_window(title: &str, pattern: &str) -> bool {
    let expr = if let Some(re) = pattern
        .strip_prefix("//")
        .and_then(|p| p.strip_suffix("//"))
    {
        re.to_string()
    } else {
        format!("^{}$", regex::escape(pattern).replace(r"\*", ".*"))
    };
    RegexBuilder::new(&expr)
        .case_insensitive(true)
        .build()
        .is_ok_and(|r| r.is_match(title))
}
#[derive(Debug)]
pub enum Stop {
    Focus,
    Permission,
    Lock,
    Incident,
}
pub trait Keyboard {
    fn before_typing(&mut self) -> Result<()> {
        self.check()
    }
    fn check(&self) -> Result<()>;
    fn supports(&self, c: char) -> bool;
    fn shift(&mut self, on: bool);
    fn symbol(&mut self, c: char) -> Result<()>;
    fn key(&mut self, k: &str) -> Result<()>;
    fn delay(&mut self, d: u16);
}
#[derive(Default)]
pub struct Target<'a> {
    pub title: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub fields: &'a [(&'a str, &'a str)],
    pub disabled: bool,
    pub default: &'a str,
    pub associations: &'a [(&'a str, &'a str)],
    pub groups: &'a [(Option<bool>, &'a str)],
}
impl Target<'_> {
    fn enabled(&self) -> bool {
        !self.disabled && self.groups.iter().find_map(|g| g.0) != Some(false)
    }
    pub fn sequence(&self, window: &str, title_match: bool) -> Option<&str> {
        if !self.enabled() {
            return None;
        }
        if !window.is_empty() {
            if let Some((_, seq)) = self
                .associations
                .iter()
                .find(|(p, _)| matches_window(window, p))
            {
                if !seq.is_empty() {
                    return Some(seq);
                }
            } else if !title_match
                || self.title.is_empty()
                || !window.to_lowercase().contains(&self.title.to_lowercase())
            {
                return None;
            }
        }
        if !self.default.is_empty() {
            return Some(self.default);
        }
        if let Some((_, s)) = self.groups.iter().find(|g| !g.1.is_empty()) {
            return Some(s);
        }
        match (self.user.is_empty(), self.password.is_empty()) {
            (true, true) => None,
            (true, false) => Some("{PASSWORD}{ENTER}"),
            (false, true) => Some("{USERNAME}{ENTER}"),
            _ => Some("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
        }
    }
    pub fn perform(&self, seq: &str, k: &mut impl Keyboard) -> Result<()> {
        ensure!(self.enabled(), "Auto-Type disabled");
        ensure!(seq.len() <= 8192, "sequence limit");
        for emit in [false, true] {
            let mut chars = seq.chars();
            while let Some(c) = chars.next() {
                k.check()?;
                if c == '}' {
                    bail!("unexpected closing brace")
                }
                if c != '{' {
                    symbol(k, c, emit)?;
                    continue;
                }
                let rest = chars.as_str();
                let (name, tail) = rest
                    .split_once('}')
                    .ok_or_else(|| anyhow::anyhow!("unclosed placeholder"))?;
                ensure!(!name.contains('{'), "nested placeholder");
                chars = tail.chars();
                let name = name.to_ascii_lowercase();
                let (name, n) = match name.rsplit_once(' ') {
                    Some((s, n)) if n.bytes().all(|b| b.is_ascii_digit()) => (s, n.parse::<u16>()?),
                    _ => (name.as_str(), 1),
                };
                if name == "delay" {
                    if emit && (1..=10000).contains(&n) {
                        k.delay(n);
                    }
                    continue;
                }
                if !(1..=100).contains(&n) {
                    continue;
                }
                let field = match name {
                    "username" => Some(self.user),
                    "password" => Some(self.password),
                    "title" => Some(self.title),
                    _ => self
                        .fields
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(name.trim_start_matches("s:")))
                        .map(|(_, v)| *v),
                };
                if let Some(value) = field {
                    for c in value.chars() {
                        symbol(k, c, emit)?;
                    }
                    continue;
                }
                let key = match name {
                    "ins" => "insert",
                    "del" => "delete",
                    "bs" | "bksp" => "backspace",
                    "add" => "+",
                    "subtract" => "-",
                    "multiply" => "*",
                    "divide" => "/",
                    _ => name,
                };
                for _ in 0..n {
                    k.check()?;
                    if matches!(key, "+" | "-" | "*" | "/" | "^" | "%" | "~" | "(" | ")") {
                        symbol(
                            k,
                            key.chars()
                                .next()
                                .expect("matched a single punctuation key"),
                            emit,
                        )?;
                    } else if emit
                        && (matches!(
                            key,
                            "tab"
                                | "enter"
                                | "up"
                                | "down"
                                | "left"
                                | "right"
                                | "insert"
                                | "delete"
                                | "home"
                                | "end"
                                | "pgup"
                                | "pgdown"
                                | "backspace"
                                | "break"
                                | "capslock"
                                | "esc"
                                | "help"
                                | "numlock"
                                | "ptrsc"
                                | "scolllock"
                                | "clearfield"
                        ) || key
                            .strip_prefix('f')
                            .and_then(|s| s.parse::<u8>().ok())
                            .is_some_and(|i| (1..=16).contains(&i)))
                    {
                        k.key(key)?;
                    }
                }
            }
        }
        Ok(())
    }
}
pub(crate) fn symbol(k: &mut impl Keyboard, c: char, emit: bool) -> Result<()> {
    k.check()?;
    if matches!(c, '\n' | '\t') {
        if emit {
            k.key(if c == '\n' { "enter" } else { "tab" })?
        }
        return Ok(());
    }
    ensure!(!c.is_control() && k.supports(c), "unsupported layout");
    if emit {
        let shift = c.is_ascii_uppercase();
        if shift {
            k.shift(true);
        }
        let result = k.check().and_then(|_| k.symbol(c));
        if shift {
            k.shift(false);
        }
        result?;
    }
    Ok(())
}

pub fn select<'a>(
    targets: &'a [Target<'a>],
    window: &str,
    title_match: bool,
    choice: Option<usize>,
) -> Result<Option<(usize, &'a str)>> {
    ensure!(!window.is_empty(), "unknown focus");
    let mut candidates = targets
        .iter()
        .enumerate()
        .filter_map(|(i, t)| t.sequence(window, title_match).map(|s| (i, s)));
    if let Some(index) = choice {
        let selected = candidates.find(|(i, _)| *i == index);
        ensure!(selected.is_some(), "entry no longer matches");
        return Ok(selected);
    }
    let first = candidates.next();
    ensure!(candidates.next().is_none(), "choose a matching entry");
    Ok(first)
}
