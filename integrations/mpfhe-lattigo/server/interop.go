package mpfhe

import (
	"fmt"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

// NewPartyWithLowSecret imports the exact Rust party secret into both ring-switching embeddings.
func NewPartyWithLowSecret(s *Setup, id int, tern []int8) (*Party, error) {
	if id < 0 || id >= s.Parties || len(tern) != s.Gold.N {
		return nil, fmt.Errorf("invalid party or small secret length")
	}
	weight := 0
	for _, value := range tern {
		if value < -1 || value > 1 {
			return nil, fmt.Errorf("nonternary small secret")
		}
		if value != 0 {
			weight++
		}
	}
	if weight != s.SmallWeight {
		return nil, fmt.Errorf("small secret weight %d, expected %d", weight, s.SmallWeight)
	}
	p := &Party{ID: id}
	kg := rlwe.NewKeyGenerator(s.Boot)
	p.skBoot = kg.GenSecretKeyNew()
	p.skSparse = kg.GenSecretKeyWithHammingWeightNew(s.SparseWeight)
	p.skQ0P = restrict(s.Q0P, p.skBoot)
	p.skSprQ0P = restrict(s.Q0P, p.skSparse)
	p.sLow = s.Gold.FromSmall(tern)
	p.skLowEmb = embedTernary(s.Q0P, tern)
	p.skLowDwn = embedTernary(s.Down, tern)
	p.skDown = rebase(s.Down, p.skBoot)
	return p, nil
}

// KeyGenWithRegisteredPublicKey builds official Lattigo evaluation keys after the Goldilocks shares pass verification.
func KeyGenWithRegisteredPublicKey(s *Setup, parties []*Party, crs []byte, registered *GoldPublicKey, hook Hook) (*PublicKeys, error) {
	if registered == nil || len(registered.A) != s.Gold.N || len(registered.B) != s.Gold.N || len(parties) != s.Parties {
		return nil, fmt.Errorf("invalid registered key or roster")
	}
	for _, poly := range []GoldPoly{registered.A, registered.B} {
		for _, v := range poly {
			if v >= GoldP {
				return nil, fmt.Errorf("noncanonical registered key")
			}
		}
	}
	for i, p := range parties {
		if p == nil || p.ID != i {
			return nil, fmt.Errorf("invalid ordered party roster")
		}
	}
	pk := &GoldPublicKey{A: append(GoldPoly(nil), registered.A...), B: append(GoldPoly(nil), registered.B...)}
	return keyGenEvaluation(s, parties, crs, hook, &PublicKeys{Pk: pk, Boot: &bootstrapping.EvaluationKeys{}})
}
