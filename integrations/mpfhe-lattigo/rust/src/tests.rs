use crate::{
    arithmetic::{self, BF, F, Q, encode, parse_poly, signed},
    backend::{self, E, Prepared},
    fri_profile::FriProfile,
    protocol::{Algorithm, Job, KAPPA, Params, RunConfig, VERSION, Witness},
    sampler, specialized,
};
use p3_field::PrimeCharacteristicRing;
use rand::{RngExt, SeedableRng, rngs::StdRng};

/// Creates deterministic test-only witnesses for all three V2 proof relations.
pub(crate) fn fixtures(n: usize) -> Vec<(Job, Vec<Witness>)> {
    let mut rng = StdRng::seed_from_u64(772819);
    let cfg = RunConfig {
        version: VERSION,
        params: Params {
            n,
            h: if n < 256 { n / 4 } else { 256 },
            kappa: KAPPA,
        },
        parties: 2,
        server_id: "11".repeat(32),
        session: "22".repeat(32),
        request: "33".repeat(32),
        key_id: "44".repeat(32),
        a: encode(&(0..n).map(|_| rng.random::<F>()).collect::<Vec<_>>()),
    };
    let mut key = Witness::empty(n);
    key.secret = sampler::sparse(n, cfg.params.h, &mut rng);
    key.error = sampler::small(n, &mut rng);
    let a = parse_poly(&cfg.a, n).unwrap();
    let b = arithmetic::keygen(&a, &key.secret, &key.error);
    let mut kg = cfg.statement(Algorithm::Keygen, 0);
    kg.b = encode(&b);
    let mut statements = vec![];
    let mut witnesses = vec![];
    for bit in 0..3 {
        let mut w = Witness::empty(n);
        w.secret = sampler::ternary(n, &mut rng);
        w.e0 = sampler::small(n, &mut rng);
        w.e1 = sampler::small(n, &mut rng);
        w.message = (0..n).map(|i| F::from_usize((i >> bit) & 1)).collect();
        let (c0, c1) = arithmetic::enc(
            &a,
            &b,
            &w.secret,
            &w.e0,
            &w.e1,
            &w.message,
            F::from_u64(KAPPA),
        );
        let mut stmt = cfg.statement(Algorithm::Enc, 0);
        stmt.b = encode(&b);
        stmt.c0 = encode(&c0);
        stmt.c1 = encode(&c1);
        stmt.bit_index = Some(bit);
        statements.push(stmt);
        witnesses.push(w);
    }
    let mut dec = cfg.statement(Algorithm::Dec, 0);
    dec.b = encode(&b);
    dec.c0 = statements[0].c0.clone();
    dec.c1 = statements[0].c1.clone();
    let mut dw = key.clone();
    dw.flood = sampler::flooding(n, &mut rng);
    dec.d = encode(&arithmetic::dec(
        &parse_poly(&dec.c1, n).unwrap(),
        &dw.secret,
        &dw.flood,
    ));
    vec![
        (
            Job {
                version: VERSION,
                statements: vec![kg],
            },
            vec![key],
        ),
        (
            Job {
                version: VERSION,
                statements,
            },
            witnesses,
        ),
        (
            Job {
                version: VERSION,
                statements: vec![dec],
            },
            vec![dw],
        ),
    ]
}

#[test]
/// Checks actual batch security, fresh hiding, compact transport, and independent terminal enforcement.
fn all_relations_roundtrip_at_b8_and_b16() {
    for profile in [FriProfile::b8(), FriProfile::b16()] {
        for (job, witnesses) in fixtures(16) {
            let compiled = job
                .statements
                .iter()
                .zip(&witnesses)
                .map(|(s, w)| specialized::compile_trace(s, Some(w)).unwrap())
                .collect::<Vec<_>>();
            let airs = compiled.iter().map(|c| c.air.clone()).collect::<Vec<_>>();
            let traces = compiled.into_iter().map(|c| c.trace).collect::<Vec<_>>();
            let setup =
                Prepared::with_profile(airs.clone(), job.digest().unwrap(), profile).unwrap();
            let first = setup.encode(setup.prove(&traces).unwrap(), true).unwrap();
            let second = setup.encode(setup.prove(&traces).unwrap(), true).unwrap();
            assert_ne!(first.bytes, second.bytes);
            assert!(first.public_opening_saved_bytes > 0);
            let verifier = Prepared::with_profile(airs, job.digest().unwrap(), profile).unwrap();
            for wire in [&first.bytes, &second.bytes] {
                verifier.verify(&verifier.decode(wire).unwrap()).unwrap();
            }
            let mut changed_job = job.clone();
            if changed_job.statements[0].algorithm == Algorithm::Dec {
                changed_job.statements[0].c0[0] = (changed_job.statements[0].c0[0] + 1) % Q;
            } else {
                changed_job.statements[0].session = "ab".repeat(32);
            }
            let changed_airs = changed_job
                .statements
                .iter()
                .map(|s| specialized::compile_trace(s, None).unwrap().air)
                .collect();
            if changed_job.statements.len() == 1 {
                let changed =
                    Prepared::with_profile(changed_airs, changed_job.digest().unwrap(), profile)
                        .unwrap();
                assert!(changed.decode(&first.bytes).is_err());
            }
            let mut proof = verifier.decode(&first.bytes).unwrap();
            proof.lookup_terminals[0].as_mut().unwrap().0 += E::ONE;
            if job.statements.len() == 3 {
                proof.lookup_terminals[1].as_mut().unwrap().0 -= E::ONE;
            }
            assert!(verifier.verify(&proof).is_err());
            let mut proof = verifier.decode(&first.bytes).unwrap();
            proof.degree_bits[0] += 1;
            assert!(verifier.verify(&proof).is_err());
            let mut bytes = first.bytes.clone();
            bytes.push(0);
            assert!(verifier.decode(&bytes).is_err());
            let mut proof = verifier.decode(&first.bytes).unwrap();
            proof.opening_proof.1.input_openings[1].opened_values[0][0][0] += F::ONE;
            assert!(verifier.verify(&proof).is_err());
        }
    }
}

#[test]
/// Rejects altered ring equations, non-Boolean inputs, wrong ranges, and inconsistent batch roles.
fn relation_and_metadata_mutations_fail() {
    for (job, witnesses) in fixtures(16) {
        for (stmt, w) in job.statements.iter().zip(&witnesses) {
            let mut changed = stmt.clone();
            match stmt.algorithm {
                Algorithm::Keygen => changed.b[0] = (changed.b[0] + 1) % Q,
                Algorithm::Enc => changed.c0[0] = (changed.c0[0] + 1) % Q,
                Algorithm::Dec => changed.d[0] = (changed.d[0] + 1) % Q,
            };
            assert!(specialized::compile_trace(&changed, Some(w)).is_err());
            if stmt.algorithm != Algorithm::Keygen {
                let mut changed = stmt.clone();
                changed.c1[0] = (changed.c1[0] + 1) % Q;
                assert!(specialized::compile_trace(&changed, Some(w)).is_err());
            }
            let mut bad = w.clone();
            if stmt.algorithm == Algorithm::Dec {
                bad.flood[0] = signed(BF + 1);
            } else {
                bad.error[0] = signed(27);
                bad.e0[0] = signed(27);
            }
            assert!(specialized::compile_trace(stmt, Some(&bad)).is_err());
            if stmt.algorithm == Algorithm::Enc {
                let mut bad = w.clone();
                bad.message[0] = F::TWO;
                assert!(specialized::compile_trace(stmt, Some(&bad)).is_err());
            }
            if stmt.algorithm != Algorithm::Enc {
                let mut bad = w.clone();
                bad.secret.fill(F::ZERO);
                assert!(specialized::compile_trace(stmt, Some(&bad)).is_err());
            }
        }
        let digest = job.digest().unwrap();
        let mut changed = job.clone();
        changed.statements[0].request = "aa".repeat(32);
        assert_ne!(changed.digest().ok(), Some(digest));
        let mut changed = job.clone();
        changed.statements[0].params.kappa = (Q - 1) / 8;
        assert!(changed.validate().is_err());
        if job.statements.len() == 3 {
            for (a, b) in [(0, 1), (1, 2)] {
                let mut changed = job.clone();
                changed.statements.swap(a, b);
                assert!(changed.validate().is_err());
            }
            let mut changed = job.clone();
            changed.statements[1] = changed.statements[0].clone();
            assert!(changed.validate().is_err());
            let mut changed = job.clone();
            changed.statements[2].party = 1;
            assert!(changed.validate().is_err());
            let mut changed = job.clone();
            changed.statements[1].b[0] += 1;
            assert!(changed.validate().is_err());
        }
    }
}

#[test]
/// Computes the soundness gate from actual full-size AIRs for every supported proof type.
fn full_size_security_gate() {
    for (job, _) in fixtures(4096) {
        let airs = job
            .statements
            .iter()
            .map(|s| specialized::compile_trace(s, None).unwrap().air)
            .collect::<Vec<_>>();
        for profile in [FriProfile::b8(), FriProfile::b16()] {
            let security = backend::preflight_security(&airs, profile).unwrap();
            assert!(security["proven_rbr_bits"].as_f64().unwrap() >= 128.0);
            assert!(security["ldr_non_hash_bits"].as_f64().unwrap() >= 144.0);
            println!(
                "{} {:?} instances={} LDR={}",
                profile.label(),
                job.statements[0].algorithm,
                airs.len(),
                security["ldr_non_hash_bits"]
            );
        }
    }
}

#[test]
/// Reuses registered key contexts while keeping online encryptions bound to their own request.
fn key_context_is_independent_of_online_request() {
    let (job, _) = fixtures(16).remove(0);
    let kg = &job.statements[0];
    let cfg = RunConfig {
        version: VERSION,
        params: kg.params.clone(),
        parties: 2,
        server_id: kg.server_id.clone(),
        session: kg.session.clone(),
        request: "aa".repeat(32),
        key_id: kg.key_id.clone(),
        a: kg.a.clone(),
    };
    let mut next = cfg.clone();
    next.request = "bb".repeat(32);
    assert_eq!(cfg.key_digest(), next.key_digest());
    assert_eq!(
        cfg.statement(Algorithm::Keygen, 0).request,
        next.statement(Algorithm::Keygen, 0).request
    );
    assert_ne!(
        cfg.statement(Algorithm::Enc, 0).request,
        next.statement(Algorithm::Enc, 0).request
    );
    next.key_id = "cc".repeat(32);
    assert_ne!(cfg.key_digest(), next.key_digest());
}
