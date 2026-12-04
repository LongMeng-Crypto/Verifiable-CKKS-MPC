use crate::arithmetic::{self, F, Q, parse_poly};
use serde::{Deserialize, Serialize};
pub use vmpckks::protocol::Witness;

pub const VERSION: u32 = 1;
pub const KAPPA: u64 = (Q - 1) / 2048;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Params {
    pub n: usize,
    pub h: usize,
    pub kappa: u64,
}
impl Params {
    /// Validates the supported Goldilocks ring and fixed Boolean lift.
    pub fn validate(&self) -> Result<(), String> {
        if !self.n.is_power_of_two()
            || !(16..=4096).contains(&self.n)
            || self.h == 0
            || self.h > self.n
            || self.kappa != KAPPA
        {
            return Err("unsupported client parameters".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    Keygen,
    Enc,
    Dec,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Variant {
    #[default]
    Pk,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Layout {
    #[default]
    SpecializedRadix4Fused,
    SpecializedRadix4Periodic,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunConfig {
    pub version: u32,
    pub params: Params,
    pub parties: usize,
    pub server_id: String,
    pub session: String,
    pub request: String,
    pub key_id: String,
    pub a: Vec<u64>,
}
impl RunConfig {
    /// Validates the public configuration for the current two-party integration.
    pub fn validate(&self) -> Result<(), String> {
        self.params.validate()?;
        if self.version != VERSION || self.parties != 2 {
            return Err("this integration requires version 1 and two parties".into());
        }
        for id in [&self.server_id, &self.session, &self.request, &self.key_id] {
            check_id(id)?;
        }
        parse_poly(&self.a, self.params.n)?;
        Ok(())
    }
    /// Creates one statement anchored to the expected roster and request.
    pub fn statement(&self, algorithm: Algorithm, party: usize) -> Statement {
        Statement {
            params: self.params.clone(),
            algorithm,
            party,
            roster: (0..self.parties).collect(),
            server_id: self.server_id.clone(),
            session: self.session.clone(),
            request: if algorithm == Algorithm::Keygen {
                "00".repeat(32)
            } else {
                self.request.clone()
            },
            key_id: self.key_id.clone(),
            bit_index: None,
            a: self.a.clone(),
            b: vec![],
            c0: vec![],
            c1: vec![],
            d: vec![],
            variant: Variant::Pk,
            layout: Layout::SpecializedRadix4Fused,
        }
    }
    /// Binds persistent party keys independently of the replaceable online request identifier.
    pub fn key_digest(&self) -> [u8; 32] {
        let mut key_config = self.clone();
        key_config.request = "00".repeat(32);
        digest(b"MPFHE/key-setup/v1", &key_config)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub params: Params,
    pub algorithm: Algorithm,
    pub party: usize,
    pub roster: Vec<usize>,
    pub server_id: String,
    pub session: String,
    pub request: String,
    pub key_id: String,
    pub bit_index: Option<usize>,
    pub a: Vec<u64>,
    pub b: Vec<u64>,
    pub c0: Vec<u64>,
    pub c1: Vec<u64>,
    pub d: Vec<u64>,
    #[serde(skip)]
    pub variant: Variant,
    #[serde(skip)]
    pub layout: Layout,
}
impl Statement {
    /// Rejects noncanonical public data and unsupported statement roles.
    pub fn validate(&self) -> Result<(), String> {
        self.params.validate()?;
        if self.roster != [0, 1] || self.party >= 2 {
            return Err("invalid party or roster".into());
        }
        for id in [&self.server_id, &self.session, &self.request, &self.key_id] {
            check_id(id)?;
        }
        for poly in [&self.a, &self.b] {
            parse_poly(poly, self.params.n)?;
        }
        match self.algorithm {
            Algorithm::Keygen => {
                if self.bit_index.is_some()
                    || !self.c0.is_empty()
                    || !self.c1.is_empty()
                    || !self.d.is_empty()
                {
                    return Err("invalid KG fields".into());
                }
            }
            Algorithm::Enc => {
                if self.bit_index.is_none_or(|i| i >= 3) || !self.d.is_empty() {
                    return Err("invalid ENC fields".into());
                }
                parse_poly(&self.c0, self.params.n)?;
                parse_poly(&self.c1, self.params.n)?;
            }
            Algorithm::Dec => {
                if self.bit_index.is_some() {
                    return Err("invalid DEC fields".into());
                }
                for poly in [&self.c0, &self.c1, &self.d] {
                    parse_poly(poly, self.params.n)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub version: u32,
    pub statements: Vec<Statement>,
}
impl Job {
    /// Validates instance count, ordered bit lanes, and shared encryption context.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != VERSION || self.statements.is_empty() {
            return Err("invalid proof job version or count".into());
        }
        let first = &self.statements[0];
        for statement in &self.statements {
            statement.validate()?;
        }
        let count = if first.algorithm == Algorithm::Enc {
            3
        } else {
            1
        };
        if self.statements.len() != count {
            return Err("unexpected proof instance count".into());
        }
        for (index, statement) in self.statements.iter().enumerate() {
            let mut normalized = statement.clone();
            normalized.c0 = first.c0.clone();
            normalized.c1 = first.c1.clone();
            normalized.d = first.d.clone();
            normalized.bit_index = first.bit_index;
            if postcard::to_allocvec(&normalized).unwrap() != postcard::to_allocvec(first).unwrap()
                || (count == 3 && statement.bit_index != Some(index))
            {
                return Err("mixed or reordered encryption batch".into());
            }
        }
        Ok(())
    }
    /// Binds the ordered complete batch to the Fiat-Shamir transcript.
    pub fn digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        Ok(digest(b"MPFHE/proof-job/v1", self))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateWitness {
    pub secret: Vec<u64>,
    pub error: Vec<u64>,
    pub e0: Vec<u64>,
    pub e1: Vec<u64>,
    pub message: Vec<u64>,
    pub flood: Vec<u64>,
}
impl PrivateWitness {
    /// Converts a private canonical wire record into a field witness.
    pub fn decode(&self, n: usize) -> Result<Witness, String> {
        Ok(Witness {
            secret: parse_poly(&self.secret, n)?,
            error: parse_poly(&self.error, n)?,
            e0: parse_poly(&self.e0, n)?,
            e1: parse_poly(&self.e1, n)?,
            message: parse_poly(&self.message, n)?,
            flood: parse_poly(&self.flood, n)?,
            salt: [0; 32],
        })
    }
    /// Encodes a field witness for a party-local file.
    pub fn encode(w: &Witness) -> Self {
        Self {
            secret: arithmetic::encode(&w.secret),
            error: arithmetic::encode(&w.error),
            e0: arithmetic::encode(&w.e0),
            e1: arithmetic::encode(&w.e1),
            message: arithmetic::encode(&w.message),
            flood: arithmetic::encode(&w.flood),
        }
    }
}

pub struct CompiledTrace {
    pub air: crate::specialized::SpecializedAir,
    pub trace: p3_matrix::dense::RowMajorMatrix<F>,
}

/// Validates a fixed-size hexadecimal identifier.
pub fn check_id(value: &str) -> Result<(), String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return Err("invalid hexadecimal identifier".into());
    }
    Ok(())
}
/// Hashes an unambiguous typed object with its application domain.
pub fn digest<T: Serialize>(domain: &[u8], value: &T) -> [u8; 32] {
    let mut bytes = domain.to_vec();
    bytes.push(0);
    bytes.extend(postcard::to_allocvec(value).unwrap());
    arithmetic::hash(&bytes)
}
