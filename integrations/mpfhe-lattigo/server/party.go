package mpfhe

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
)

// Sizer is implemented by every Lattigo share type.
type Sizer interface{ BinarySize() int }

// ShareEvent describes one message a party sends during a protocol.
type ShareEvent struct {
	Protocol string // e.g. "pk-low", "relin", "galois", "evk:dense->sparse", "decrypt"
	Round    int
	Party    int
	Share    Sizer // the Lattigo share object itself (also a BinaryMarshaler)
}

// Hook receives every share before it is aggregated. A verifier attaches
// here: it sees exactly what the other parties would see.
type Hook func(ShareEvent)

// Party holds one participant's secret-key shares. Nothing in here is ever
// sent; only the shares produced by the protocols are.
type Party struct {
	ID int

	skBoot   *rlwe.SecretKey // share of the joint key, large ring, full modulus chain
	skQ0P    *rlwe.SecretKey // same share, restricted to (q0, p0)
	skSparse *rlwe.SecretKey // share of the sparse bootstrapping secret, full chain
	skSprQ0P *rlwe.SecretKey // same, restricted to (q0, p0)
	sLow     GoldPoly        // share of the joint small-ring key (sparse ternary), over Goldilocks
	skLowEmb *rlwe.SecretKey // the same share embedded in the large ring (Y -> X^gap), over (q0, p0)
	skLowDwn *rlwe.SecretKey // the same, over (q0, small P)
	skDown   *rlwe.SecretKey // skBoot over (q0, small P)
}

// NewParty samples a party's secret shares.
func NewParty(s *Setup, id int) *Party {
	p := &Party{ID: id}

	kgBoot := rlwe.NewKeyGenerator(s.Boot)
	p.skBoot = kgBoot.GenSecretKeyNew()
	p.skSparse = kgBoot.GenSecretKeyWithHammingWeightNew(s.SparseWeight)
	p.skQ0P = restrict(s.Q0P, p.skBoot)
	p.skSprQ0P = restrict(s.Q0P, p.skSparse)

	// One small sparse ternary share, used on both sides of the bridge: as a
	// Goldilocks polynomial for key generation and decryption, and embedded
	// in the large ring for the ring-switching keys.
	tern := s.Gold.SparseTernary(s.SmallWeight)
	p.sLow = s.Gold.FromSmall(tern)
	p.skLowEmb = embedTernary(s.Q0P, tern)
	p.skLowDwn = embedTernary(s.Down, tern)
	p.skDown = rebase(s.Down, p.skBoot)
	return p
}

// restrict copies the first moduli of sk into a key of the smaller parameter
// set (same ring degree, prefix of the modulus chain).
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

// embedTernary maps a small-ring ternary key s(Y) to s(X^gap) in the large
// ring of target, in Lattigo's key format (NTT and Montgomery form).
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

// rebase returns sk (small coefficients) over the moduli of target, whose
// first Q prime is shared with sk and whose P prime is not.
func rebase(target rlwe.Parameters, sk *rlwe.SecretKey) *rlwe.SecretKey {
	out := rlwe.NewSecretKey(target)
	copy(out.Value.Q.Coeffs[0], sk.Value.Q.Coeffs[0])
	rq, rp := target.RingQ(), target.RingP()
	buff := rq.NewPoly()
	rlwe.ExtendBasisSmallNormAndCenterNTTMontgomery(rq, rp, out.Value.Q, buff, out.Value.P)
	return out
}
