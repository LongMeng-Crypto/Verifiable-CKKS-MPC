use crate::{
    arithmetic::{F, hash},
    circuit::CircuitAir,
    compact::{self, InnerMmcs, QueryCache, RecordingMmcs},
    fri_profile::{self, FriProfile},
};
use p3_air::{AirLayout, BaseAir};
use p3_batch_stark::{
    BatchProof, PreparedBatchVerifier, ProverData, StarkInstance, prove_batch, verify_batch,
};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{PrimeCharacteristicRing, extension::CubicTrinomialExtensionField};
use p3_fri::HidingFriPcs;
use p3_lookup::LogUpGadget;
use p3_matrix::dense::RowMajorMatrix;
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{OpeningShape, StarkConfig};
use rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ops::{Deref, DerefMut},
    sync::Mutex,
    time::Instant,
};

pub const PROFILE: &str = "mpfhe-v2-batch-gl3-sha256-hiding-v1";
pub type E = CubicTrinomialExtensionField<F>;
type M = RecordingMmcs;
type EM = ExtensionMmcs<F, E, M>;
type PCS = HidingFriPcs<F, Radix2DitParallel<F>, M, EM, StdRng>;
type CH = SerializingChallenger64<F, HashChallenger<u8, Sha256, 32>>;
pub type Config = StarkConfig<PCS, E, CH>;
pub type Proof = BatchProof<Config>;

const PUBLIC_BATCH: usize = 3;

/// Constructs the public or private hiding Merkle commitment scheme.
fn input_mmcs(
    context: [u8; 32],
    public_only: bool,
    profile: FriProfile,
    cache: QueryCache,
    parallel_salts: bool,
) -> M {
    let rng = if public_only {
        let mut seed = b"VMPCKKS/public-preprocessing-only/v3".to_vec();
        seed.extend(context);
        seed.extend(profile.canonical_bytes());
        StdRng::from_seed(hash(&seed))
    } else {
        crate::private_rng()
    };
    let inner = InnerMmcs::new(
        SerializingHasher::new(Sha256),
        CompressionFunctionFromHasher::new(Sha256),
        0,
        rng,
    )
    .with_parallel_salts(!public_only && parallel_salts);
    M::new(inner, public_only, cache)
}
/// Constructs the hiding STARK configuration and bound transcript.
fn config(
    context: [u8; 32],
    public_only: bool,
    profile: FriProfile,
    cache: QueryCache,
    options: ProverOptions,
    dft: Radix2DitParallel<F>,
) -> Config {
    let mmcs = input_mmcs(context, public_only, profile, cache, options.parallel_salts);
    let params = profile.parameters(EM::new(mmcs.clone()));
    let pcs_rng = if public_only {
        let mut seed = b"VMPCKKS/public-pcs-only/v3".to_vec();
        seed.extend(context);
        seed.extend(profile.canonical_bytes());
        StdRng::from_seed(hash(&seed))
    } else {
        crate::private_rng()
    };
    let pcs = PCS::new(dft, mmcs, params, 3, pcs_rng);
    let mut prefix = PROFILE.as_bytes().to_vec();
    prefix.push(0);
    prefix.extend(crate::PLONKY3_REVISION.as_bytes());
    prefix.extend(profile.canonical_bytes());
    prefix.extend(context);
    StarkConfig::new(pcs, CH::from_hasher(prefix, Sha256))
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProverOptions {
    pub parallel_salts: bool,
    pub reuse_dft: bool,
}
impl Default for ProverOptions {
    /// Returns the current default configuration.
    fn default() -> Self {
        Self {
            parallel_salts: true,
            reuse_dft: true,
        }
    }
}

pub struct Prepared {
    pub airs: Vec<CircuitAir>,
    pub data: ProverData<Config>,
    pub context: [u8; 32],
    pub profile: FriProfile,
    pub security: Value,
    pub setup_seconds: f64,
    pub options: ProverOptions,
    pub verifier_metadata_seconds: f64,
    verifier: Option<PreparedBatchVerifier<Config, CircuitAir>>,
    dft: Radix2DitParallel<F>,
    query_cache: QueryCache,

    capture_lock: Mutex<()>,
}

pub struct GeneratedProof {
    proof: Proof,
    public_indices: Vec<usize>,
    context: [u8; 32],
    profile: FriProfile,
}
impl GeneratedProof {
    /// Returns the proof without its local compact-opening metadata.
    pub fn into_proof(self) -> Proof {
        self.proof
    }
}
impl Deref for GeneratedProof {
    type Target = Proof;
    /// Returns the underlying generated STARK proof.
    fn deref(&self) -> &Self::Target {
        &self.proof
    }
}
impl DerefMut for GeneratedProof {
    /// Returns mutable access to the generated STARK proof.
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.proof
    }
}

pub struct EncodedProof {
    pub bytes: Vec<u8>,
    pub expanded_size_bytes: usize,
    pub public_opening_saved_bytes: usize,
}
impl Prepared {
    /// Prepares the AIR with the current B8 hiding configuration.
    pub fn new(airs: Vec<CircuitAir>, context: [u8; 32]) -> Result<Self, String> {
        Self::with_profile(airs, context, FriProfile::default())
    }
    /// Prepares the AIR using the selected secure FRI profile.
    pub fn with_profile(
        airs: Vec<CircuitAir>,
        context: [u8; 32],
        profile: FriProfile,
    ) -> Result<Self, String> {
        Self::with_options(airs, context, profile, ProverOptions::default())
    }
    /// Prepares the AIR with the selected prover execution options.
    pub fn with_options(
        airs: Vec<CircuitAir>,
        context: [u8; 32],
        profile: FriProfile,
        options: ProverOptions,
    ) -> Result<Self, String> {
        Self::with_verifier_cache(airs, context, profile, options, true)
    }
    /// Prepares public commitments and optional checked verifier metadata.
    pub fn with_verifier_cache(
        airs: Vec<CircuitAir>,
        context: [u8; 32],
        profile: FriProfile,
        options: ProverOptions,
        verifier_cache: bool,
    ) -> Result<Self, String> {
        let start = Instant::now();
        profile.validate()?;
        preflight_security(&airs, profile)?;
        let query_cache = compact::query_cache();
        let dft = Radix2DitParallel::default();
        let setup_config = config(
            context,
            true,
            profile,
            query_cache.clone(),
            options,
            dft.clone(),
        );
        let data = ProverData::from_airs_and_degrees(
            &setup_config,
            &airs,
            &airs
                .iter()
                .map(|a| a.rows.ilog2() as usize + 1)
                .collect::<Vec<_>>(),
        )
        .map_err(|e| format!("setup: {e:?}"))?;
        drop(setup_config);
        let security = security_counts(&airs, &data.common.lookups, profile)?;
        let metadata_start = Instant::now();
        let verifier = if verifier_cache {
            let common = p3_batch_stark::CommonData {
                preprocessed: data.common.preprocessed.as_ref().map(|p| {
                    p3_batch_stark::common::GlobalPreprocessed {
                        commitment: p.commitment.clone(),
                        instances: p.instances.clone(),
                        matrix_to_instance: p.matrix_to_instance.clone(),
                    }
                }),
                lookups: data.common.lookups.clone(),
            };
            let cfg = config(
                context,
                false,
                profile,
                query_cache.clone(),
                options,
                dft.clone(),
            );
            Some(
                PreparedBatchVerifier::new(
                    cfg,
                    airs.clone(),
                    common,
                    airs.iter().map(|a| a.rows.ilog2() as usize + 1).collect(),
                )
                .map_err(|e| format!("verifier metadata: {e:?}"))?,
            )
        } else {
            None
        };
        let verifier_metadata_seconds = if verifier_cache {
            metadata_start.elapsed().as_secs_f64()
        } else {
            0.0
        };

        let dft = if options.reuse_dft {
            dft
        } else {
            Radix2DitParallel::default()
        };
        Ok(Self {
            airs,
            data,
            context,
            profile,
            security,
            setup_seconds: start.elapsed().as_secs_f64(),
            options,
            verifier_metadata_seconds,
            verifier,
            dft,
            query_cache,
            capture_lock: Mutex::new(()),
        })
    }
    /// Generates a fresh hiding proof and captures its public query coordinates.
    pub fn prove(&self, traces: &[RowMajorMatrix<F>]) -> Result<GeneratedProof, String> {
        let _capture = self
            .capture_lock
            .lock()
            .map_err(|_| "public query capture lock poisoned".to_string())?;
        compact::clear_indices(&self.query_cache);
        let dft = if self.options.reuse_dft {
            self.dft.clone()
        } else {
            Radix2DitParallel::default()
        };
        let cfg = config(
            self.context,
            false,
            self.profile,
            self.query_cache.clone(),
            self.options,
            dft,
        );
        if traces.len() != self.airs.len() {
            return Err("wrong batch trace count".into());
        }
        let instances: Vec<_> = self
            .airs
            .iter()
            .zip(traces)
            .map(|(air, trace)| StarkInstance {
                air,
                trace,
                public_values: vec![],
            })
            .collect();
        let proof =
            prove_batch(&cfg, &instances, &self.data).map_err(|e| format!("prove: {e:?}"))?;
        let public_indices = compact::recorded_indices(&self.query_cache);
        if public_indices.len() != self.profile.num_queries {
            return Err("public opening query indices were not captured".into());
        }
        Ok(GeneratedProof {
            proof,
            public_indices,
            context: self.context,
            profile: self.profile,
        })
    }
    /// Verifies proof shape, transcript, lookups, and all cryptographic openings.
    pub fn verify(&self, proof: &Proof) -> Result<(), String> {
        if proof.degree_bits
            != self
                .airs
                .iter()
                .map(|a| a.rows.ilog2() as usize + 1)
                .collect::<Vec<_>>()
        {
            return Err("unexpected trace degree".into());
        }
        if proof.lookup_terminals.len() != self.airs.len()
            || proof
                .lookup_terminals
                .iter()
                .any(|terminal| terminal.as_ref().is_none_or(|t| t.0 != E::ZERO))
        {
            return Err("every batch instance must have its own zero lookup terminal".into());
        }
        if let Some(verifier) = &self.verifier {
            return verifier
                .verify(proof, &vec![vec![]; self.airs.len()])
                .map_err(|e| format!("verify: {e:?}"));
        }
        let dft = if self.options.reuse_dft {
            self.dft.clone()
        } else {
            Radix2DitParallel::default()
        };
        let cfg = config(
            self.context,
            false,
            self.profile,
            self.query_cache.clone(),
            self.options,
            dft,
        );
        verify_batch(
            &cfg,
            &self.airs,
            proof,
            &vec![vec![]; self.airs.len()],
            &self.data.common,
        )
        .map_err(|e| format!("verify: {e:?}"))
    }
    /// Serializes a proof with optional authenticated public-opening compaction.
    pub fn encode(
        &self,
        generated: GeneratedProof,
        compact_wire: bool,
    ) -> Result<EncodedProof, String> {
        let GeneratedProof {
            mut proof,
            public_indices,
            context,
            profile,
        } = generated;
        if context != self.context || profile != self.profile {
            return Err("generated proof belongs to a different statement/profile".into());
        }
        let expanded_size_bytes = postcard::to_allocvec(&Envelope {
            version: 3,
            profile: PROFILE.into(),
            fri_profile: self.profile,
            statement_digest: self.context,
            public_indices: None,
            proof: &proof,
        })
        .map_err(|e| e.to_string())?
        .len();
        let indices = if compact_wire {
            let indices = public_indices;
            if indices.len() != self.profile.num_queries {
                return Err("public opening query indices were not captured".into());
            }
            let batch = proof
                .opening_proof
                .1
                .input_openings
                .get_mut(PUBLIC_BATCH)
                .ok_or("missing public preprocessing opening")?;
            if batch.opened_values.len() != self.profile.num_queries {
                return Err("unexpected public preprocessing query count".into());
            }
            batch.opened_values.clear();
            batch.opening_proof.0.clear();
            batch.opening_proof.1.sibling_hashes.clear();
            Some(indices)
        } else {
            None
        };
        let bytes = postcard::to_allocvec(&Envelope {
            version: 3,
            profile: PROFILE.into(),
            fri_profile: self.profile,
            statement_digest: self.context,
            public_indices: indices,
            proof,
        })
        .map_err(|e| e.to_string())?;
        let saved = expanded_size_bytes.saturating_sub(bytes.len());
        Ok(EncodedProof {
            bytes,
            expanded_size_bytes,
            public_opening_saved_bytes: saved,
        })
    }
    /// Decodes and authenticates the proof envelope before verification.
    pub fn decode(&self, bytes: &[u8]) -> Result<Proof, String> {
        let envelope = parse_envelope(bytes, self.context)?;
        if envelope.fri_profile != self.profile {
            return Err("unexpected verifier-selected FRI profile".into());
        }
        let mut proof = envelope.proof;
        if let Some(indices) = envelope.public_indices {
            let batch = proof
                .opening_proof
                .1
                .input_openings
                .get_mut(PUBLIC_BATCH)
                .ok_or("missing compact public preprocessing slot")?;
            if !batch.opened_values.is_empty()
                || !batch.opening_proof.0.is_empty()
                || !batch.opening_proof.1.sibling_hashes.is_empty()
            {
                return Err("noncanonical compact public opening".into());
            }
            let data = self
                .data
                .prover_only
                .preprocessed_prover_data
                .as_ref()
                .ok_or("missing authenticated public preprocessing")?
                .public_preprocessing_data()
                .ok_or("private data cannot reconstruct public opening")?;
            let mmcs = input_mmcs(
                self.context,
                false,
                self.profile,
                self.query_cache.clone(),
                false,
            );
            let (values, opening) =
                mmcs.open_public_checked(&indices, data, self.profile.num_queries)?;
            batch.opened_values = values;
            batch.opening_proof = opening;
        }
        Ok(proof)
    }
}
/// Checks actual batch geometry before allocating any public low-degree extension.
pub fn preflight_security(airs: &[CircuitAir], profile: FriProfile) -> Result<Value, String> {
    if airs.is_empty() || airs.len() > 3 {
        return Err("unsupported instance count".into());
    }
    let gadget = LogUpGadget::new();
    let lookups = airs
        .iter()
        .map(|air| {
            let unpacked =
                p3_lookup::Lookups::<F>::from_air::<E, _>(air).map_err(|e| e.to_string())?;
            let log = p3_batch_stark::symbolic::get_log_num_quotient_chunks::<F, E, _, _>(
                air,
                AirLayout::from_air::<F>(air),
                air.rows,
                &unpacked,
                1,
                &gadget,
            );
            Ok(unpacked.pack_same_bus_with_degree(1 << log, |lookup| {
                gadget.constraint_degree_with_transition(lookup, 0)
            }))
        })
        .collect::<Result<Vec<_>, String>>()?;
    security_counts(airs, &lookups, profile)
}

/// Applies the proven LDR bound to conservative aggregate counts for the whole batch.
fn security_counts(
    airs: &[CircuitAir],
    lookups: &[p3_lookup::Lookups<F>],
    profile: FriProfile,
) -> Result<Value, String> {
    let gadget = LogUpGadget::new();
    let mut constraints = 0;
    let mut chunks = 0;
    let mut functions = 0;
    let mut interactions = 0;
    let mut degree = 0;
    let rows = airs[0].rows;
    let mut geometries = vec![];
    for (air, lookup) in airs.iter().zip(lookups) {
        if air.rows != rows || rows < 512 {
            return Err("batch requires equal supported trace heights".into());
        }
        let layout = AirLayout::from_air::<F>(air);
        let (base, ext) = p3_batch_stark::symbolic::get_symbolic_constraints::<F, E, _, _>(
            air, layout, lookup, &gadget,
        );
        let d = p3_batch_stark::symbolic::get_max_constraint_degree::<F, E, _, _>(
            air, layout, rows, lookup, &gadget,
        );
        let log = p3_batch_stark::symbolic::get_log_num_quotient_chunks::<F, E, _, _>(
            air, layout, rows, lookup, 1, &gadget,
        );
        let c = 1 << (log + 1);
        let f = p3_batch_stark::num_batched_openings(
            air.width(),
            !air.main_next_row_columns().is_empty(),
            air.preprocessed_width(),
            !air.preprocessed_next_row_columns().is_empty(),
            c,
            lookup.len(),
            3,
            OpeningShape::hiding(3),
        );
        constraints += base.len() + ext.len();
        chunks += c;
        functions += f;
        interactions += air.lookup_interactions_per_row();
        degree = degree.max(d);
        geometries.push(json!({"rows":rows,"active_rows":air.active_rows,"main_columns":air.width(),"public_columns":air.preprocessed_width(),"private_ntts":air.private_ntts,"constraints":base.len()+ext.len(),"degree":d,"quotient_chunks":c,"lookup_columns":lookup.len()}));
    }
    let shape = p3_security::shape::InstanceShape {
        log_trace_length: rows.ilog2() as usize + 1,
        modulus_bits: 191,
        collision_resistance: 128,
        num_batched_functions: functions,
    };
    let params = p3_security::shape::StarkAirParams {
        num_constraints: constraints,
        max_constraint_degree: degree,
        num_quotient_chunks: chunks.next_power_of_two(),
        max_combo: 2,
    };
    let mut report = fri_profile::security(&params, &shape, interactions, profile)?;
    report.as_object_mut().unwrap().extend(json!({"profile":PROFILE,"instances":geometries,"constraints":constraints,"quotient_chunks":chunks,"deep_chunk_bound":chunks.next_power_of_two(),"batched_functions":functions,"lookup_interactions_per_row":interactions,"lookup_terminals":"each instance independently zero","counting":"sum constraints/openings/interactions; round total quotient chunks upward for the DEEP bound"}).as_object().unwrap().clone());
    Ok(report)
}

#[derive(Serialize, Deserialize)]
#[serde(bound(serialize = "P: Serialize", deserialize = "P: Deserialize<'de>"))]
pub struct Envelope<P = Proof> {
    pub version: u32,
    pub profile: String,
    pub fri_profile: FriProfile,
    pub statement_digest: [u8; 32],
    pub public_indices: Option<Vec<usize>>,
    pub proof: P,
}

/// Serializes a full proof with its authenticated context.
pub fn serialize(context: [u8; 32], proof: Proof) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(&Envelope {
        version: 3,
        profile: PROFILE.into(),
        fri_profile: FriProfile::default(),
        statement_digest: context,
        public_indices: None,
        proof,
    })
    .map_err(|e| e.to_string())
}
/// Parses an envelope and checks its version, profile, and context.
fn parse_envelope(bytes: &[u8], expected: [u8; 32]) -> Result<Envelope, String> {
    let (envelope, rest): (Envelope, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|e| e.to_string())?;
    if !rest.is_empty()
        || envelope.version != 3
        || envelope.profile != PROFILE
        || envelope.statement_digest != expected
    {
        return Err("wrong statement/profile/version or trailing bytes".into());
    }
    envelope.fri_profile.validate()?;
    Ok(envelope)
}
/// Decodes a full proof with the expected context.
pub fn deserialize(bytes: &[u8], expected: [u8; 32]) -> Result<Proof, String> {
    let envelope = parse_envelope(bytes, expected)?;
    if envelope.public_indices.is_some() {
        return Err("compact proof requires authenticated Prepared data".into());
    }
    Ok(envelope.proof)
}
