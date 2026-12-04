use crate::{
    arithmetic::{self, F, center, encode, parse_poly},
    backend::{Prepared, ProverOptions},
    fri_profile::FriProfile,
    protocol::{Algorithm, Job, KAPPA, Params, PrivateWitness, RunConfig, VERSION, Witness},
    sampler, specialized,
};
use p3_field::PrimeCharacteristicRing;
use rand::RngExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path, time::Instant};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    key_digest: [u8; 32],
    party: usize,
    b: Vec<u64>,
    witness: PrivateWitness,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    a: Vec<u64>,
    b: Vec<u64>,
    shares: Vec<Vec<u64>>,
    key_id: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ciphertext {
    c0: Vec<u64>,
    c1: Vec<u64>,
}

/// Reads a bounded JSON file without accepting trailing tokens.
fn read<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if metadata.len() > 64 * 1024 * 1024 {
        return Err("input file exceeds 64 MiB".into());
    }
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{path}: {e}"))
}
/// Writes JSON through a private temporary file and an atomic rename.
fn write<T: Serialize>(path: impl AsRef<Path>, value: &T) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temporary = path.with_extension("tmp");
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| e.to_string())?;
    out.write_all(&serde_json::to_vec(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    drop(out);
    fs::rename(temporary, path).map_err(|e| e.to_string())
}
/// Encodes a byte identifier as lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}
/// Samples a fresh public run identifier from the operating-system-seeded CSPRNG.
fn fresh_id() -> String {
    hex(&crate::private_rng().random::<[u8; 32]>())
}
/// Retrieves a required named CLI option.
fn arg<'a>(args: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    args.get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing --{name}"))
}
/// Parses a nonnegative integer option with a supplied default.
fn integer(args: &BTreeMap<String, String>, name: &str, default: usize) -> Result<usize, String> {
    args.get(name)
        .map(|v| v.parse().map_err(|_| format!("invalid --{name}")))
        .unwrap_or(Ok(default))
}
/// Selects one of the two approved 128-bit FRI profiles.
fn profile(args: &BTreeMap<String, String>) -> Result<FriProfile, String> {
    match arg(args, "profile")? {
        "b8" => Ok(FriProfile::b8()),
        "b16" => Ok(FriProfile::b16()),
        _ => Err("profile must be b8 or b16".into()),
    }
}
/// Checks a private party state against the complete current public run.
fn state(args: &BTreeMap<String, String>, cfg: &RunConfig) -> Result<State, String> {
    let state: State = read(arg(args, "state")?)?;
    if state.key_digest != cfg.key_digest() || state.party >= cfg.parties {
        return Err("state belongs to another run or party".into());
    }
    Ok(state)
}
/// Checks the registered joint key and its ordered public shares.
fn public_key(args: &BTreeMap<String, String>, cfg: &RunConfig) -> Result<PublicKey, String> {
    let pk: PublicKey = read(arg(args, "pk")?)?;
    if pk.key_id != cfg.key_id || pk.a != cfg.a || pk.shares.len() != cfg.parties {
        return Err("unregistered key".into());
    }
    let mut total = vec![F::ZERO; cfg.params.n];
    for share in &pk.shares {
        total = arithmetic::add(&total, &parse_poly(share, cfg.params.n)?);
    }
    if encode(&total) != pk.b {
        return Err("joint key does not match registered shares".into());
    }
    Ok(pk)
}
/// Generates public common randomness and fixed client parameters.
fn init(args: &BTreeMap<String, String>) -> Result<(), String> {
    let n = integer(args, "n", 4096)?;
    let h = integer(args, "h", 256)?;
    if n != 4096 || h != 256 {
        return Err("the integration CLI requires N=4096 and H=256".into());
    }
    let mut rng = crate::private_rng();
    let cfg = RunConfig {
        version: VERSION,
        params: Params { n, h, kappa: KAPPA },
        parties: 2,
        server_id: arg(args, "server-id")?.into(),
        session: fresh_id(),
        request: fresh_id(),
        key_id: fresh_id(),
        a: encode(&(0..n).map(|_| rng.random::<F>()).collect::<Vec<_>>()),
    };
    cfg.validate()?;
    write(arg(args, "out")?, &cfg)
}
/// Samples a party key and publishes its actual Goldilocks key-share relation.
fn keygen(args: &BTreeMap<String, String>, cfg: &RunConfig) -> Result<(), String> {
    let party = integer(args, "party", usize::MAX)?;
    if party >= cfg.parties {
        return Err("invalid key-generation party".into());
    }
    let mut rng = crate::private_rng();
    let n = cfg.params.n;
    let mut witness = Witness::empty(n);
    witness.secret = sampler::sparse(n, cfg.params.h, &mut rng);
    witness.error = sampler::small(n, &mut rng);
    let b = encode(&arithmetic::keygen(
        &parse_poly(&cfg.a, n)?,
        &witness.secret,
        &witness.error,
    ));
    let mut statement = cfg.statement(Algorithm::Keygen, party);
    statement.b = b.clone();
    let out = Path::new(arg(args, "out")?);
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    write(
        out.join("state.json"),
        &State {
            key_digest: cfg.key_digest(),
            party,
            b,
            witness: PrivateWitness::encode(&witness),
        },
    )?;
    write(
        out.join("low-secret.json"),
        &witness
            .secret
            .iter()
            .map(|&v| center(v) as i8)
            .collect::<Vec<_>>(),
    )?;
    write(
        out.join("kg-witness.json"),
        &vec![PrivateWitness::encode(&witness)],
    )?;
    write(
        out.join("kg-job.json"),
        &Job {
            version: VERSION,
            statements: vec![statement],
        },
    )
}
/// Encrypts three independently randomized Boolean bit planes for one input party.
fn encrypt(args: &BTreeMap<String, String>, cfg: &RunConfig) -> Result<(), String> {
    let state = state(args, cfg)?;
    let pk = public_key(args, cfg)?;
    let n = cfg.params.n;
    if pk.shares[state.party] != state.b {
        return Err("party key share was replaced".into());
    }
    let mut rng = crate::private_rng();
    let digits: Vec<u8> = (0..n).map(|_| rng.random_range(0..8)).collect();
    let a = parse_poly(&pk.a, n)?;
    let b = parse_poly(&pk.b, n)?;
    let mut statements = vec![];
    let mut witnesses = vec![];
    for bit in 0..3 {
        let mut w = Witness::empty(n);
        w.secret = sampler::ternary(n, &mut rng);
        w.e0 = sampler::small(n, &mut rng);
        w.e1 = sampler::small(n, &mut rng);
        w.message = digits.iter().map(|d| F::from_u8((d >> bit) & 1)).collect();
        let (c0, c1) = arithmetic::enc(
            &a,
            &b,
            &w.secret,
            &w.e0,
            &w.e1,
            &w.message,
            F::from_u64(cfg.params.kappa),
        );
        let mut statement = cfg.statement(Algorithm::Enc, state.party);
        statement.b = pk.b.clone();
        statement.bit_index = Some(bit);
        statement.c0 = encode(&c0);
        statement.c1 = encode(&c1);
        statements.push(statement);
        witnesses.push(PrivateWitness::encode(&w));
    }
    let out = Path::new(arg(args, "out")?);
    write(out.join("digits.json"), &digits)?;
    write(out.join("enc-witness.json"), &witnesses)?;
    write(
        out.join("enc-job.json"),
        &Job {
            version: VERSION,
            statements,
        },
    )
}
/// Samples flooding and creates a share for the authorized exact final ciphertext.
fn decrypt(args: &BTreeMap<String, String>, cfg: &RunConfig) -> Result<(), String> {
    let state = state(args, cfg)?;
    let pk = public_key(args, cfg)?;
    let n = cfg.params.n;
    if pk.shares[state.party] != state.b {
        return Err("party key share was replaced".into());
    }
    let ciphertext: Ciphertext = read(arg(args, "ciphertext")?)?;
    parse_poly(&ciphertext.c0, n)?;
    let c1 = parse_poly(&ciphertext.c1, n)?;
    let mut w = state.witness.decode(n)?;
    w.flood = sampler::flooding(n, &mut crate::private_rng());
    let d = arithmetic::dec(&c1, &w.secret, &w.flood);
    let mut statement = cfg.statement(Algorithm::Dec, state.party);
    statement.b = state.b;
    statement.c0 = ciphertext.c0;
    statement.c1 = ciphertext.c1;
    statement.d = encode(&d);
    let out = Path::new(arg(args, "out")?);
    write(
        out.join("dec-witness.json"),
        &vec![PrivateWitness::encode(&w)],
    )?;
    write(
        out.join("dec-job.json"),
        &Job {
            version: VERSION,
            statements: vec![statement],
        },
    )
}
/// Returns the median of a nonempty timing sample.
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[sorted.len() / 2]
}
/// Reads this process's peak resident memory in KiB when available.
fn peak_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmHWM:")
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(0)
}
/// Compiles public or private AIRs and measures one direct batch proof.
fn benchmark(args: &BTreeMap<String, String>, verify: bool) -> Result<(), String> {
    let job: Job = read(arg(args, "job")?)?;
    let digest = job.digest()?;
    let selected = profile(args)?;
    let count = integer(args, "repetitions", 1)?;
    let warmup = integer(args, "warmup", 0)?;
    if count == 0 || count > 1000 || warmup > 100 {
        return Err("invalid repetition count".into());
    }
    let start = Instant::now();
    let witnesses: Option<Vec<PrivateWitness>> = if verify {
        None
    } else {
        Some(read(arg(args, "witness")?)?)
    };
    if witnesses
        .as_ref()
        .is_some_and(|w| w.len() != job.statements.len())
    {
        return Err("wrong witness count".into());
    }
    let mut airs = vec![];
    let mut traces = vec![];
    for (index, statement) in job.statements.iter().enumerate() {
        let witness = witnesses
            .as_ref()
            .map(|w| w[index].decode(statement.params.n))
            .transpose()?;
        let compiled = specialized::compile_trace(statement, witness.as_ref())?;
        airs.push(compiled.air);
        if !verify {
            traces.push(compiled.trace);
        }
    }
    let trace_seconds = start.elapsed().as_secs_f64();
    let prepared =
        Prepared::with_verifier_cache(airs, digest, selected, ProverOptions::default(), verify)?;
    let mut times = vec![];
    let mut codec_times = vec![];
    let mut first_verify = 0.0;
    let mut proof_bytes = 0;
    let mut expanded_size = 0;
    if verify {
        let bytes = fs::read(arg(args, "proof")?).map_err(|e| e.to_string())?;
        proof_bytes = bytes.len();
        for i in 0..warmup + count {
            let start = Instant::now();
            let proof = prepared.decode(&bytes)?;
            let codec = start.elapsed().as_secs_f64();
            let start = Instant::now();
            prepared.verify(&proof)?;
            let elapsed = start.elapsed().as_secs_f64();
            if i == 0 {
                first_verify = elapsed + codec;
            }
            if i >= warmup {
                times.push(elapsed);
                codec_times.push(codec);
            }
        }
    } else {
        for i in 0..warmup + count {
            let start = Instant::now();
            let generated = prepared.prove(&traces)?;
            let prove = start.elapsed().as_secs_f64();
            let start = Instant::now();
            let encoded = prepared.encode(generated, true)?;
            let codec = start.elapsed().as_secs_f64();
            if i >= warmup {
                times.push(prove);
                codec_times.push(codec);
            }
            proof_bytes = encoded.bytes.len();
            expanded_size = encoded.expanded_size_bytes;
            if i + 1 == warmup + count {
                fs::write(arg(args, "proof")?, encoded.bytes).map_err(|e| e.to_string())?;
            }
        }
    }
    let core = median(&times);
    let codec = median(&codec_times);
    let total = median(
        &times
            .iter()
            .zip(&codec_times)
            .map(|(a, b)| a + b)
            .collect::<Vec<_>>(),
    );
    let report = json!({"mode":if verify {"verify"}else{"prove"},"fri_profile":selected.label(),"party":job.statements[0].party,"algorithm":job.statements[0].algorithm,"instances":job.statements.len(),"job_digest":hex(&digest),"trace_seconds":trace_seconds,"setup_seconds":prepared.setup_seconds,"verifier_metadata_seconds":prepared.verifier_metadata_seconds,"core_seconds":core,"codec_seconds":codec,"prover_seconds":if verify {Value::Null}else{json!(trace_seconds+prepared.setup_seconds+total)},"preprocessing_seconds":if verify {json!(trace_seconds+prepared.setup_seconds)}else{Value::Null},"verification_seconds":if verify {json!(total)}else{Value::Null},"cold_verification_seconds":if verify {json!(trace_seconds+prepared.setup_seconds+first_verify)}else{Value::Null},"proof_bytes":proof_bytes,"expanded_proof_bytes":expanded_size,"peak_rss_kib":peak_kib(),"rayon_threads":std::env::var("RAYON_NUM_THREADS").unwrap_or_default(),"warmup":warmup,"repetitions":count,"samples_seconds":times,"codec_samples_seconds":codec_times,"security":prepared.security});
    write(arg(args, "metrics")?, &report)
}
/// Dispatches the isolated party-local and public-verifier commands.
pub fn run() -> Result<(), String> {
    let mut argv = std::env::args().skip(1);
    let command = argv
        .next()
        .ok_or("expected init, keygen, encrypt, decrypt, prove, or verify")?;
    let mut args = BTreeMap::new();
    while let Some(name) = argv.next() {
        let key = name
            .strip_prefix("--")
            .ok_or("expected named option")?
            .to_owned();
        let value = argv.next().ok_or("missing option value")?;
        if args.insert(key, value).is_some() {
            return Err("duplicate option".into());
        }
    }
    if command == "init" {
        return init(&args);
    }
    if command == "prove" || command == "verify" {
        return benchmark(&args, command == "verify");
    }
    let cfg: RunConfig = read(arg(&args, "config")?)?;
    cfg.validate()?;
    match command.as_str() {
        "keygen" => keygen(&args, &cfg),
        "encrypt" => encrypt(&args, &cfg),
        "decrypt" => decrypt(&args, &cfg),
        _ => Err("unknown command".into()),
    }
}
