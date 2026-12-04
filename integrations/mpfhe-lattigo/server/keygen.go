package mpfhe

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/utils"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

// PublicKeys is everything the joint key generation outputs. All of it is
// public; no party (and no dealer) ever holds the joint secret.
type PublicKeys struct {
	// Pk is the joint encryption key of the small ring over Goldilocks: what
	// clients use.
	Pk *GoldPublicKey

	// LowToBig switches a small-ring ciphertext, embedded in the large ring,
	// to the joint key of the large ring. BigToLow is the way back.
	LowToBig *rlwe.EvaluationKey
	BigToLow *rlwe.EvaluationKey

	// Boot holds the relinearization key, the Galois keys, and the
	// dense<->sparse encapsulation keys, all under the joint key.
	Boot *bootstrapping.EvaluationKeys
}

// KeyGen runs the joint key generation among the parties. crsKey seeds the
// common reference string all parties share. hook may be nil.
func KeyGen(s *Setup, parties []*Party, crsKey []byte, hook Hook) (*PublicKeys, error) {
	if len(parties) != s.Parties {
		return nil, fmt.Errorf("expected %d parties, got %d", s.Parties, len(parties))
	}
	if hook == nil {
		hook = func(ShareEvent) {}
	}

	pks := &PublicKeys{Boot: &bootstrapping.EvaluationKeys{}}

	// 1. Joint public key of the small ring, over Goldilocks.
	{
		a := s.Gold.Uniform(append([]byte("pk:"), crsKey...))
		b := make(GoldPoly, s.Gold.N)
		for _, p := range parties {
			sh := s.GoldPKShare(p, a)
			hook(ShareEvent{"pk", 1, p.ID, sh})
			b = s.Gold.Add(b, sh)
		}
		pks.Pk = &GoldPublicKey{B: b, A: a}
	}

	return keyGenEvaluation(s, parties, crsKey, hook, pks)
}

// keyGenEvaluation generates Lattigo evaluation keys without resampling the registered small-ring public key.
func keyGenEvaluation(s *Setup, parties []*Party, crsKey []byte, hook Hook, pks *PublicKeys) (*PublicKeys, error) {
	if len(parties) != s.Parties {
		return nil, fmt.Errorf("wrong evaluation-key roster")
	}
	if hook == nil {
		hook = func(ShareEvent) {}
	}
	crs, err := sampling.NewKeyedPRNG(crsKey)
	if err != nil {
		return nil, err
	}
	// 2. Key-switching keys between secrets, each as one round of shares.
	evk := func(name string, params rlwe.ParameterProvider, in, out func(*Party) *rlwe.SecretKey, opts ...rlwe.EvaluationKeyParameters) (*rlwe.EvaluationKey, error) {
		proto := multiparty.NewEvaluationKeyGenProtocol(params)
		crp := proto.SampleCRP(crs, opts...)
		agg := proto.AllocateShare(opts...)
		for i, p := range parties {
			sh := proto.AllocateShare(opts...)
			if err := proto.GenShare(in(p), out(p), crp, &sh); err != nil {
				return nil, fmt.Errorf("%s: party %d: %w", name, p.ID, err)
			}
			hook(ShareEvent{"evk:" + name, 1, p.ID, sh})
			if i == 0 {
				agg = sh
			} else if err := proto.AggregateShares(agg, sh, &agg); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		key := rlwe.NewEvaluationKey(params, opts...)
		return key, proto.GenEvaluationKey(agg, crp, key)
	}

	dense := func(p *Party) *rlwe.SecretKey { return p.skBoot }
	denseQ0P := func(p *Party) *rlwe.SecretKey { return p.skQ0P }
	sparse := func(p *Party) *rlwe.SecretKey { return p.skSparse }
	sparseQ0P := func(p *Party) *rlwe.SecretKey { return p.skSprQ0P }
	lowEmb := func(p *Party) *rlwe.SecretKey { return p.skLowEmb }

	if pks.LowToBig, err = evk("low->big", s.Q0P, lowEmb, denseQ0P); err != nil {
		return nil, err
	}
	// Under the small secret: small P, power-of-two digits.
	downOpts := rlwe.EvaluationKeyParameters{BaseTwoDecomposition: utils.Pointy(s.DownDigitBits)}
	denseDown := func(p *Party) *rlwe.SecretKey { return p.skDown }
	lowDown := func(p *Party) *rlwe.SecretKey { return p.skLowDwn }
	if pks.BigToLow, err = evk("big->low", s.Down, denseDown, lowDown, downOpts); err != nil {
		return nil, err
	}
	if pks.Boot.EvkDenseToSparse, err = evk("dense->sparse", s.Q0P, denseQ0P, sparseQ0P); err != nil {
		return nil, err
	}
	if pks.Boot.EvkSparseToDense, err = evk("sparse->dense", s.Boot, sparse, dense); err != nil {
		return nil, err
	}

	// 3. Relinearization key (two rounds).
	rlk := rlwe.NewRelinearizationKey(s.Boot)
	{
		proto := multiparty.NewRelinearizationKeyGenProtocol(s.Boot)
		crp := proto.SampleCRP(crs)
		n := len(parties)
		eph := make([]*rlwe.SecretKey, n)
		r1 := make([]multiparty.RelinearizationKeyGenShare, n)
		r2 := make([]multiparty.RelinearizationKeyGenShare, n)
		for i, p := range parties {
			eph[i], r1[i], r2[i] = proto.AllocateShare()
			proto.GenShareRoundOne(p.skBoot, crp, eph[i], &r1[i])
			hook(ShareEvent{"relin", 1, p.ID, r1[i]})
		}
		_, agg1, agg2 := proto.AllocateShare()
		for i := range parties {
			if i == 0 {
				agg1 = r1[0]
			} else {
				proto.AggregateShares(agg1, r1[i], &agg1)
			}
		}
		for i, p := range parties {
			proto.GenShareRoundTwo(eph[i], p.skBoot, agg1, &r2[i])
			hook(ShareEvent{"relin", 2, p.ID, r2[i]})
			if i == 0 {
				agg2 = r2[0]
			} else {
				proto.AggregateShares(agg2, r2[i], &agg2)
			}
		}
		proto.GenRelinearizationKey(agg1, agg2, rlk)
	}

	// 4. Galois keys (one round each).
	gks := make([]*rlwe.GaloisKey, 0, len(s.GaloisEls))
	{
		proto := multiparty.NewGaloisKeyGenProtocol(s.Boot)
		for _, galEl := range s.GaloisEls {
			crp := proto.SampleCRP(crs)
			agg := proto.AllocateShare()
			for i, p := range parties {
				sh := proto.AllocateShare()
				if err := proto.GenShare(p.skBoot, galEl, crp, &sh); err != nil {
					return nil, fmt.Errorf("galois %d: party %d: %w", galEl, p.ID, err)
				}
				hook(ShareEvent{"galois", 1, p.ID, sh})
				if i == 0 {
					agg = sh
				} else if err := proto.AggregateShares(agg, sh, &agg); err != nil {
					return nil, err
				}
			}
			gk := rlwe.NewGaloisKey(s.Boot)
			if err := proto.GenGaloisKey(agg, crp, gk); err != nil {
				return nil, err
			}
			gks = append(gks, gk)
		}
	}

	pks.Boot.MemEvaluationKeySet = rlwe.NewMemEvaluationKeySet(rlk, gks...)
	return pks, nil
}
