#[test]
fn rqbench_combined() -> Result<()> {
    use keerust::{
        keys::Factors,
        vault::{self, bench},
    };
    use std::time::Instant;
    const PASS: &str = "synthetic key passphrase";
    const PASSWORD: &str = "synthetic vault password";
    vault::set_file_limits([256; 7])?;
    let material = generate("Benchmark", Zeroizing::new(PASS.into()), Profile::Hybrid)?;
    let fp = &material.key.fingerprint;
    let key = private(material.secret.as_bytes(), fp)?;
    let certs = [public(material.public.as_bytes(), fp)?];
    let unwrap = |bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
        ensure!(verify(&certs, bytes)?.contains(fp), "wrong signer");
        let (signed, _) = CleartextSignedMessage::from_armor(bytes)?;
        let value = decrypt(&key, PASS, signed.signed_text().as_bytes())?;
        ensure!(value.len() == 32, "invalid factor length");
        Ok(value)
    };
    let mut old = Factors {
        password: Some(""),
        ..Default::default()
    };
    for mb in [50, 100] {
        let (data, _) = bench::source(mb, &mut old)?;
        let original = vault::inspect(&data, &mut old)?;
        for trial in 1..=3 {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("vault");
            let envelope = dir.path().join("factor.asc");
            let start = Instant::now();
            {
                let secret = Zeroizing::new(rand::random::<[u8; 32]>());
                let encrypted = encrypt(&certs, secret.as_slice(), Policy::HybridOnly)?;
                std::fs::write(&envelope, sign(&key, PASS, encrypted.as_bytes())?)?;
                bench::upgrade(
                    &data,
                    &mut old,
                    &mut Factors {
                        password: Some(PASSWORD),
                        file: Some(secret.as_slice()),
                        token: None,
                    },
                    &path,
                )?;
            }
            let convert = start.elapsed().as_secs_f64();
            let size = path.metadata()?.len();
            let run = |op: &mut dyn FnMut(&mut Factors) -> Result<()>| -> Result<f64> {
                let t = Instant::now();
                let secret = unwrap(&std::fs::read(&envelope)?)?;
                op(&mut Factors {
                    password: Some(PASSWORD),
                    file: Some(&secret),
                    token: None,
                })?;
                Ok(t.elapsed().as_secs_f64())
            };
            let open = run(&mut |f| {
                let mut count = 0;
                vault::visit_catalog_with_progress(
                    &vault::read_database(&path)?,
                    f,
                    |_, _, _, _, _| {
                        count += 1;
                        Ok(())
                    },
                )?;
                assert_eq!(count, 1000);
                Ok(())
            })?;
            let read = run(&mut |f| {
                assert_eq!(*vault::read_field_at(&path, f, 999, "Title")?, "Test 999");
                Ok(())
            })?;
            bench::KDF.with_borrow_mut(Vec::clear);
            let edit = run(&mut |f| vault::edit_fields_at(&path, f, 999, &[("Title", "Changed")]))?;
            let times = bench::KDF.take();
            assert_eq!(times.len(), 3);
            run(&mut |f| {
                assert_eq!(*vault::read_field_at(&path, f, 999, "Title")?, "Changed");
                assert_eq!(
                    vault::inspect(&vault::read_database(&path)?, f)?.attachment_hashes,
                    original.attachment_hashes
                );
                Ok(())
            })?;
            let mut bad = std::fs::read(&envelope)?;
            let marker = b"BEGIN PGP MESSAGE";
            let pos = bad
                .windows(marker.len())
                .position(|s| s == marker)
                .context("missing envelope")?;
            bad[pos] = b'X';
            assert!(verify(&certs, &bad).is_err());
            let mut missing = Factors {
                password: Some(PASSWORD),
                ..Default::default()
            };
            let error = vault::read_field_at(&path, &mut missing, 999, "Title").unwrap_err();
            ensure!(
                error.to_string().contains("Cannot authenticate"),
                "unexpected error: {error}"
            );
            println!(
                "COMBINED,{mb},{trial},{},{size},{},{convert:.4},{open:.4},{read:.4},{edit:.4},{:.4},{:.4},{:.4}",
                data.len(),
                bad.len(),
                times[0],
                times[1],
                times[2]
            );
        }
    }
    Ok(())
}
