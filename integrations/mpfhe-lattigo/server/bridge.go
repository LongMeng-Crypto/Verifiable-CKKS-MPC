package mpfhe

import (
	"fmt"
	"math/big"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

// The bridge is the public, key-free step that connects the two worlds: the
// small ring over Goldilocks (client, parties, proofs) and the small ring
// over Lattigo's bottom prime q0 (the server's ring switching). It is a
// coefficient-wise modulus switch, x -> round(x * to / from).

func switchMod(v, from, to uint64) uint64 {
	hi, lo := bits.Mul64(v, to)
	lo, c := bits.Add64(lo, from/2, 0)
	hi += c
	q, _ := bits.Div64(hi, lo, from)
	if q >= to {
		q -= to
	}
	return q
}

// BridgeIn takes a client ciphertext over Goldilocks and returns it over q0,
// as a Lattigo small-ring ciphertext ready for RingUp.
func (sv *Server) BridgeIn(ct *GoldCiphertext) (*rlwe.Ciphertext, error) {
	if len(ct.C0) != sv.Low.N() {
		return nil, fmt.Errorf("ciphertext degree %d, expected %d", len(ct.C0), sv.Low.N())
	}
	q0 := sv.Low.Q()[0]
	out := rlwe.NewCiphertext(sv.Low, 1, 0)
	for i, src := range []GoldPoly{ct.C0, ct.C1} {
		dst := out.Value[i].Coeffs[0]
		for k, v := range src {
			dst[k] = switchMod(v, GoldP, q0)
		}
	}
	rq := sv.Low.RingQ().AtLevel(0)
	rq.NTT(out.Value[0], out.Value[0])
	rq.NTT(out.Value[1], out.Value[1])
	out.IsNTT = true
	out.IsBatched = false

	scale := new(big.Float).SetPrec(128).Mul(ct.Scale, new(big.Float).SetUint64(q0))
	scale.Quo(scale, new(big.Float).SetUint64(GoldP))
	out.Scale = rlwe.NewScale(scale)
	return out, nil
}

// BridgeOut takes the server's final small-ring ciphertext over q0 and
// returns it over Goldilocks, ready for the parties' decryption shares.
// Everything in the ciphertext, noise included, grows by p/q0.
func (sv *Server) BridgeOut(ct *rlwe.Ciphertext) (*GoldCiphertext, error) {
	if ct.Level() != 0 || ct.Value[0].N() != sv.Low.N() {
		return nil, fmt.Errorf("BridgeOut expects a level-0 small-ring ciphertext")
	}
	q0 := sv.Low.Q()[0]
	rq := sv.Low.RingQ().AtLevel(0)
	tmp := ct.CopyNew()
	rq.INTT(tmp.Value[0], tmp.Value[0])
	rq.INTT(tmp.Value[1], tmp.Value[1])
	out := &GoldCiphertext{C0: make(GoldPoly, sv.Low.N()), C1: make(GoldPoly, sv.Low.N())}
	for i, dst := range []GoldPoly{out.C0, out.C1} {
		for k, v := range tmp.Value[i].Coeffs[0] {
			dst[k] = switchMod(v, q0, GoldP)
		}
	}
	scale := new(big.Float).SetPrec(128).Mul(&ct.Scale.Value, new(big.Float).SetUint64(GoldP))
	out.Scale = scale.Quo(scale, new(big.Float).SetUint64(q0))
	return out, nil
}
