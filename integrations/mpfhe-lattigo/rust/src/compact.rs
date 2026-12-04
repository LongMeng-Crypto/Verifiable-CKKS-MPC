use crate::arithmetic::F;
use p3_commit::{BatchOpening, BatchOpeningRef, HidingMmcs, Mmcs, MmcsProofGeometry};
use p3_matrix::{Dimensions, Matrix};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::rngs::StdRng;
use std::sync::{Arc, Mutex};

pub type InnerMmcs = MerkleTreeHidingMmcs<
    F,
    u8,
    SerializingHasher<Sha256>,
    CompressionFunctionFromHasher<Sha256, 2, 32>,
    StdRng,
    2,
    32,
    4,
>;

pub type QueryCache = Arc<Mutex<Vec<usize>>>;

/// Creates a shared cache for public opening query coordinates.
pub fn query_cache() -> QueryCache {
    Arc::new(Mutex::new(Vec::new()))
}

/// Returns the public preprocessing query coordinates.
pub fn recorded_indices(cache: &QueryCache) -> Vec<usize> {
    cache
        .lock()
        .expect("public query recorder poisoned")
        .clone()
}

/// Clears previously recorded public query coordinates.
pub fn clear_indices(cache: &QueryCache) {
    cache
        .lock()
        .expect("public query recorder poisoned")
        .clear();
}

pub struct RecordedData<M> {
    pub inner: <InnerMmcs as Mmcs<F>>::ProverData<M>,
    pub is_public: bool,
}

pub struct RecordingMmcs {
    inner: InnerMmcs,
    public_setup: bool,
    queries: QueryCache,
}

impl RecordingMmcs {
    /// Constructs a recording wrapper for the hiding Merkle commitment scheme.
    pub fn new(inner: InnerMmcs, public_setup: bool, queries: QueryCache) -> Self {
        Self {
            inner,
            public_setup,
            queries,
        }
    }

    /// Returns the public preprocessing query coordinates.
    pub fn recorded_indices(&self) -> Vec<usize> {
        recorded_indices(&self.queries)
    }

    /// Clears previously recorded public query coordinates.
    pub fn clear_indices(&self) {
        clear_indices(&self.queries);
    }

    /// Reconstructs an opening only for authenticated public preprocessing.
    pub fn open_public_checked<M: Matrix<F>>(
        &self,
        indices: &[usize],
        data: &RecordedData<M>,
        expected_queries: usize,
    ) -> Result<(Vec<Vec<Vec<F>>>, <Self as Mmcs<F>>::MultiProof), String> {
        if !data.is_public {
            return Err("compact opening reconstruction requires public preprocessing".into());
        }
        if indices.len() != expected_queries {
            return Err("wrong public preprocessing query count".into());
        }
        let height = self.inner.get_max_height(&data.inner);
        if indices.iter().any(|&index| index >= height) {
            return Err("public preprocessing query index out of range".into());
        }

        Ok(self.inner.open_multi_batch(indices, &data.inner))
    }
}

impl Clone for RecordingMmcs {
    /// Forks the commitment state without duplicating a private random stream.
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            public_setup: self.public_setup,
            queries: self.queries.clone(),
        }
    }
}

impl Mmcs<F> for RecordingMmcs {
    type ProverData<M> = RecordedData<M>;
    type Commitment = <InnerMmcs as Mmcs<F>>::Commitment;
    type Proof = <InnerMmcs as Mmcs<F>>::Proof;
    type MultiProof = <InnerMmcs as Mmcs<F>>::MultiProof;
    type Error = <InnerMmcs as Mmcs<F>>::Error;

    /// Returns the commitment geometry used to validate opening shapes.
    fn proof_geometry(&self, log_height: usize) -> Option<MmcsProofGeometry> {
        self.inner.proof_geometry(log_height)
    }

    /// Commits the supplied matrices using the configured hiding backend.
    fn commit<M: Matrix<F>>(&self, inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        let (commitment, inner) = self.inner.commit(inputs);
        (
            commitment,
            RecordedData {
                inner,
                is_public: self.public_setup,
            },
        )
    }

    /// Opens a committed batch and records public preprocessing coordinates.
    fn open_batch<M: Matrix<F>>(
        &self,
        index: usize,
        prover_data: &Self::ProverData<M>,
    ) -> BatchOpening<F, Self> {
        let (values, proof) = self.inner.open_batch(index, &prover_data.inner).unpack();
        BatchOpening::new(values, proof)
    }

    /// Returns the matrices owned by the commitment data.
    fn get_matrices<'a, M: Matrix<F>>(&self, prover_data: &'a Self::ProverData<M>) -> Vec<&'a M> {
        self.inner.get_matrices(&prover_data.inner)
    }

    /// Authenticates a batch opening against the expected commitment.
    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        index: usize,
        batch_opening: BatchOpeningRef<'_, F, Self>,
    ) -> Result<(), Self::Error> {
        let (values, proof) = batch_opening.unpack();
        self.inner.verify_batch(
            commit,
            dimensions,
            index,
            BatchOpeningRef::new(values, proof),
        )
    }

    /// Opens the requested positions across committed matrices.
    fn open_multi_batch<M: Matrix<F>>(
        &self,
        indices: &[usize],
        prover_data: &Self::ProverData<M>,
    ) -> (Vec<Vec<Vec<F>>>, Self::MultiProof) {
        if prover_data.is_public {
            *self.queries.lock().expect("public query recorder poisoned") = indices.to_vec();
        }
        self.inner.open_multi_batch(indices, &prover_data.inner)
    }

    /// Authenticates multiple matrix openings at the requested positions.
    fn verify_multi_batch<R: AsRef<[F]> + PartialEq>(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        indices: &[usize],
        opened_values: &[Vec<R>],
        proof: &Self::MultiProof,
    ) -> Result<(), Self::Error> {
        self.inner
            .verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}

impl HidingMmcs<F> for RecordingMmcs {}
