package mpfhe

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
)

type Sizer interface{ BinarySize() int }

type ShareEvent struct {
	Protocol string
	Round    int
	Party    int
	Share    Sizer
}

type Hook func(ShareEvent)

type Party struct {
	ID int

	skBoot   *rlwe.SecretKey
	skQ0P    *rlwe.SecretKey
	skSparse *rlwe.SecretKey
	skSprQ0P *rlwe.SecretKey
	sLow     GoldPoly
	skLowEmb *rlwe.SecretKey
	skLowDwn *rlwe.SecretKey
	skDown   *rlwe.SecretKey
}

// NewParty samples a party's secret shares.
func NewParty(s *Setup, id int) *Party {
	p := &Party{ID: id}

	kgBoot := rlwe.NewKeyGenerator(s.Boot)
	p.skBoot = kgBoot.GenSecretKeyNew()
	p.skSparse = kgBoot.GenSecretKeyWithHammingWeightNew(s.SparseWeight)
	p.skQ0P = restrict(s.Q0P, p.skBoot)
	p.skSprQ0P = restrict(s.Q0P, p.skSparse)

	tern := s.Gold.SparseTernary(s.SmallWeight)
	p.sLow = s.Gold.FromSmall(tern)
	p.skLowEmb = embedTernary(s.Q0P, tern)
	p.skLowDwn = embedTernary(s.Down, tern)
	p.skDown = rebase(s.Down, p.skBoot)
	return p
}

// restrict copies a secret key onto the target prefix of its modulus chain.
func restrict(target rlwe.Parameters, sk *rlwe.SecretKey) *rlwe.SecretKey {
	out := rlwe.NewSecretKey(target)
	for i := range out.Value.Q.Coeffs {
		copy(out.Value.Q.Coeffs[i], sk.Value.Q.Coeffs[i])
	}
	for i := range out.Value.P.Coeffs {
		copy(out.Value.P.Coeffs[i], sk.Value.P.Coeffs[i])
	}
	return out
}

// embedTernary embeds small-ring ternary coefficients into the target ring in NTT Montgomery form.
func embedTernary(target rlwe.Parameters, tern []int8) *rlwe.SecretKey {
	out := rlwe.NewSecretKey(target)
	gap := target.N() / len(tern)
	fill := func(r *ring.Ring, pol ring.Poly) {
		for j, sub := range r.SubRings[:r.Level()+1] {
			q := sub.Modulus
			for i, v := range tern {
				switch v {
				case 1:
					pol.Coeffs[j][i*gap] = 1
				case -1:
					pol.Coeffs[j][i*gap] = q - 1
				}
			}
		}
		r.NTT(pol, pol)
		r.MForm(pol, pol)
	}
	fill(target.RingQ(), out.Value.Q)
	if target.PCount() > 0 {
		fill(target.RingP(), out.Value.P)
	}
	return out
}

// rebase represents a small-norm secret key over the target key-switching moduli.
func rebase(target rlwe.Parameters, sk *rlwe.SecretKey) *rlwe.SecretKey {
	out := rlwe.NewSecretKey(target)
	copy(out.Value.Q.Coeffs[0], sk.Value.Q.Coeffs[0])
	rq, rp := target.RingQ(), target.RingP()
	buff := rq.NewPoly()
	rlwe.ExtendBasisSmallNormAndCenterNTTMontgomery(rq, rp, out.Value.Q, buff, out.Value.P)
	return out
}
