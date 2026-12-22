use anyhow::Result;
use keerust::{
    keys::Factors,
    vault::{Format, Memory, convert},
};
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("provide an output directory"))?,
    );
    fs::create_dir_all(&dir)?;
    let source = include_bytes!("../tests/data/ProtectedStrings.kdbx");
    let mut factors = Factors {
        password: Some("masterpw"),
        ..Default::default()
    };
    let modern = dir.join("Sample");
    convert(
        source,
        &mut factors,
        &modern,
        Format::Rqdbx,
        Memory::default(),
    )?;
    convert(
        &fs::read(modern)?,
        &mut factors,
        &dir.join("Sample-legacy"),
        Format::Legacy,
        Memory::default(),
    )?;
    println!("Verified RQDBX 1.0 and legacy copies of the public sample.");
    Ok(())
}
