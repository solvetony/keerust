#[test]
fn rqbench_hybrid() -> Result<()> {
    use std::time::Instant;
    const PASS: &str = "synthetic test key";
    for (name, profile) in [
        ("Balanced", Profile::Balanced),
        ("Maximum", Profile::Hybrid),
    ] {
        let material = generate("Benchmark", Zeroizing::new(PASS.into()), profile)?;
        let fp = &material.key.fingerprint;
        let key = private(material.secret.as_bytes(), fp)?;
        let certs = [public(material.public.as_bytes(), fp)?];
        for trial in 1..=5 {
            let data: [u8; 32] = rand::random();
            let t = Instant::now();
            let wrapped = encrypt(&certs, &data, Policy::HybridOnly)?;
            let enc = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let signed = sign(&key, PASS, wrapped.as_bytes())?;
            let sign_time = t.elapsed().as_secs_f64();
            let t = Instant::now();
            assert!(verify(&certs, &signed)?.contains(fp));
            let verify_time = t.elapsed().as_secs_f64();
            let t = Instant::now();
            assert_eq!(&*decrypt(&key, PASS, wrapped.as_bytes())?, &data);
            let dec = t.elapsed().as_secs_f64();
            println!(
                "HYBRID,{name},{trial},{},{enc:.6},{sign_time:.6},{verify_time:.6},{dec:.6}",
                signed.len()
            );
        }
    }
    Ok(())
}
