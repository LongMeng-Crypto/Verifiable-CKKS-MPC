package mpfhe

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	mrand "math/rand"
)

// This file is the client-and-parties side: RLWE over the Goldilocks prime
// in the small ring (N = 4096 in the agreed set). It is a plain reference so
// the testbed runs end to end; the Plonky3 prototype replaces it. Lattigo is
// not involved here because it cannot hold a 64-bit prime.
//
// The samplers below are NOT cryptographic-grade (math/rand seeded from
// crypto/rand, float64 Gaussians). They have the right shape and bounds.

// GoldP is the Goldilocks prime 2^64 - 2^32 + 1.
const GoldP uint64 = 0xFFFFFFFF00000001

func gAdd(a, b uint64) uint64 {
	s, c := bits.Add64(a, b, 0)
	if c == 1 || s >= GoldP {
		s -= GoldP
	}
	return s
}

func gSub(a, b uint64) uint64 {
	d, br := bits.Sub64(a, b, 0)
	if br == 1 {
		d += GoldP
	}
	return d
}

func gMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, r := bits.Div64(hi, lo, GoldP)
	return r
}

func gPow(a, e uint64) uint64 {
	r := uint64(1)
	for ; e > 0; e >>= 1 {
		if e&1 == 1 {
			r = gMul(r, a)
		}
		a = gMul(a, a)
	}
	return r
}

func gFromInt(v int64) uint64 {
	if v >= 0 {
		return uint64(v)
	}
	return GoldP - uint64(-v)
}

// gCenter lifts x to (-p/2, p/2].
func gCenter(x uint64) int64 {
	if x > GoldP/2 {
		return -int64(GoldP - x)
	}
	return int64(x)
}

// GoldPoly is a polynomial mod (X^N + 1, GoldP) in coefficient form.
type GoldPoly []uint64

// BinarySize is the wire size: 8 bytes per coefficient.
func (p GoldPoly) BinarySize() int { return 8 * len(p) }

// GoldRing does negacyclic arithmetic of degree N over Goldilocks.
type GoldRing struct {
	N       int
	psi     []uint64 // psi^i, psi a primitive 2N-th root of unity
	psiInv  []uint64 // psi^-i / N
	omega   []uint64 // powers of psi^2 for the cyclic NTT
	omegaIn []uint64
	rng     *mrand.Rand
}

// NewGoldRing builds the ring of degree 2^logN.
func NewGoldRing(logN int) *GoldRing {
	n := 1 << logN
	psi := gPow(7, (GoldP-1)/uint64(2*n)) // 7 generates the multiplicative group
	if gPow(psi, uint64(n)) != GoldP-1 {
		panic("goldilocks: bad 2N-th root of unity")
	}
	psiInv := gPow(psi, GoldP-2)
	nInv := gPow(uint64(n), GoldP-2)
	r := &GoldRing{N: n, psi: make([]uint64, n), psiInv: make([]uint64, n), omega: make([]uint64, n/2), omegaIn: make([]uint64, n/2)}
	a, b := uint64(1), nInv
	for i := 0; i < n; i++ {
		r.psi[i], r.psiInv[i] = a, b
		a, b = gMul(a, psi), gMul(b, psiInv)
	}
	w, wi := gMul(psi, psi), gMul(psiInv, psiInv)
	a, b = 1, 1
	for i := 0; i < n/2; i++ {
		r.omega[i], r.omegaIn[i] = a, b
		a, b = gMul(a, w), gMul(b, wi)
	}
	var seed [8]byte
	if _, err := crand.Read(seed[:]); err != nil {
		panic(err)
	}
	r.rng = mrand.New(mrand.NewSource(int64(binary.LittleEndian.Uint64(seed[:]))))
	return r
}

func (r *GoldRing) ntt(a []uint64, roots []uint64) {
	n := r.N
	for i, j := 1, 0; i < n; i++ {
		bit := n >> 1
		for ; j&bit != 0; bit >>= 1 {
			j ^= bit
		}
		j ^= bit
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
	for length := 2; length <= n; length <<= 1 {
		step := n / length
		for i := 0; i < n; i += length {
			for k := 0; k < length/2; k++ {
				u, v := a[i+k], gMul(a[i+k+length/2], roots[k*step])
				a[i+k], a[i+k+length/2] = gAdd(u, v), gSub(u, v)
			}
		}
	}
}

// Mul returns a*b mod (X^N + 1).
func (r *GoldRing) Mul(a, b GoldPoly) GoldPoly {
	x, y := make([]uint64, r.N), make([]uint64, r.N)
	for i := range x {
		x[i], y[i] = gMul(a[i], r.psi[i]), gMul(b[i], r.psi[i])
	}
	r.ntt(x, r.omega)
	r.ntt(y, r.omega)
	for i := range x {
		x[i] = gMul(x[i], y[i])
	}
	r.ntt(x, r.omegaIn)
	for i := range x {
		x[i] = gMul(x[i], r.psiInv[i])
	}
	return x
}

// Add returns a+b.
func (r *GoldRing) Add(a, b GoldPoly) GoldPoly {
	out := make(GoldPoly, r.N)
	for i := range out {
		out[i] = gAdd(a[i], b[i])
	}
	return out
}

// Neg returns -a.
func (r *GoldRing) Neg(a GoldPoly) GoldPoly {
	out := make(GoldPoly, r.N)
	for i := range out {
		out[i] = gSub(0, a[i])
	}
	return out
}

// Uniform expands a public polynomial from a seed (the common reference string).
func (r *GoldRing) Uniform(seed []byte) GoldPoly {
	var s int64
	for _, b := range seed {
		s = s*131 + int64(b)
	}
	src := mrand.New(mrand.NewSource(s))
	out := make(GoldPoly, r.N)
	for i := range out {
		for {
			if v := src.Uint64(); v < GoldP {
				out[i] = v
				break
			}
		}
	}
	return out
}

// SparseTernary samples a secret share: exactly weight coefficients in {-1,+1}.
func (r *GoldRing) SparseTernary(weight int) []int8 {
	out := make([]int8, r.N)
	for _, i := range r.rng.Perm(r.N)[:weight] {
		out[i] = int8(2*r.rng.Intn(2) - 1)
	}
	return out
}

// UniformTernary samples encryption randomness.
func (r *GoldRing) UniformTernary() []int8 {
	out := make([]int8, r.N)
	for i := range out {
		out[i] = int8(r.rng.Intn(3) - 1)
	}
	return out
}

// Gaussian samples a rounded Gaussian with |x| <= bound (resampling beyond).
func (r *GoldRing) Gaussian(sigma, bound float64) GoldPoly {
	out := make(GoldPoly, r.N)
	for i := range out {
		for {
			if v := math.Round(r.rng.NormFloat64() * sigma); math.Abs(v) <= bound {
				out[i] = gFromInt(int64(v))
				break
			}
		}
	}
	return out
}

// FromSmall maps small signed coefficients into the field.
func (r *GoldRing) FromSmall(v []int8) GoldPoly {
	out := make(GoldPoly, len(v))
	for i := range v {
		out[i] = gFromInt(int64(v[i]))
	}
	return out
}

// GoldCiphertext is (c0, c1) with c0 + c1*s = message + noise.
type GoldCiphertext struct {
	C0, C1 GoldPoly
	Scale  *big.Float // what a message value of 1.0 is multiplied by
}

// BinarySize is the wire size.
func (c GoldCiphertext) BinarySize() int { return c.C0.BinarySize() + c.C1.BinarySize() }

// GoldPublicKey is (b, a) with b = -a*s + e under the joint secret.
type GoldPublicKey struct{ B, A GoldPoly }

// GoldPKShare is one party's contribution b_i = -a*s_i + e_i.
func (s *Setup) GoldPKShare(p *Party, a GoldPoly) GoldPoly {
	e := s.Gold.Gaussian(s.NoiseSigma, s.NoiseBound)
	return s.Gold.Add(s.Gold.Neg(s.Gold.Mul(a, p.sLow)), e)
}

// EncryptGold is the whole client side: values go straight into the
// coefficients at scale p/MessageRatio and are encrypted under one prime.
// Values must satisfy |v| <= 1.
func (s *Setup) EncryptGold(pk *GoldPublicKey, values []float64) (*GoldCiphertext, error) {
	if len(values) > s.Gold.N {
		return nil, fmt.Errorf("at most %d values", s.Gold.N)
	}
	scale := new(big.Float).SetPrec(128).Quo(new(big.Float).SetUint64(GoldP), big.NewFloat(s.MessageRatio))
	sc, _ := scale.Float64()
	m := make(GoldPoly, s.Gold.N)
	for i, v := range values {
		m[i] = gFromInt(int64(math.Round(v * sc)))
	}
	g := s.Gold
	u := g.FromSmall(g.UniformTernary())
	c0 := g.Add(g.Add(g.Mul(pk.B, u), g.Gaussian(s.NoiseSigma, s.NoiseBound)), m)
	c1 := g.Add(g.Mul(pk.A, u), g.Gaussian(s.NoiseSigma, s.NoiseBound))
	return &GoldCiphertext{C0: c0, C1: c1, Scale: scale}, nil
}

// DecryptionShare is one party's h_i = c1*s_i + f_i with flooding noise f_i,
// |f_i| <= FloodBound. This is the statement each party proves.
func (s *Setup) DecryptionShare(p *Party, ct *GoldCiphertext) GoldPoly {
	sigma := math.Exp2(s.LogFloodSigma)
	f := s.Gold.Gaussian(sigma, s.FloodBoundFactor*sigma)
	return s.Gold.Add(s.Gold.Mul(ct.C1, p.sLow), f)
}

// CombineDigits is the receiver: add c0 and every share, round each
// coefficient to the nearest multiple of p/T, return the digits.
func (s *Setup) CombineDigits(ct *GoldCiphertext, shares []GoldPoly) []int {
	x := ct.C0
	for _, h := range shares {
		x = s.Gold.Add(x, h)
	}
	return roundDigits(x, s.T)
}

func roundDigits(x GoldPoly, t int) []int {
	out := make([]int, len(x))
	p := new(big.Int).SetUint64(GoldP)
	half := new(big.Int).Rsh(p, 1)
	tb := big.NewInt(int64(t))
	for i, v := range x {
		// round(v * t / p) mod t
		n := new(big.Int).SetUint64(v)
		n.Mul(n, tb).Add(n, half).Div(n, p)
		out[i] = int(n.Int64()) % t
	}
	return out
}
