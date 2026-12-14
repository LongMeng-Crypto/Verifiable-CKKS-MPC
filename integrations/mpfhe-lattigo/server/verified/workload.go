package verified

import (
	"fmt"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"math/big"
	"mpfhe"
	"time"
)

// product multiplies two slot ciphertexts and restores the computation scale.
func product(sv *mpfhe.Server, a, b *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	out, err := sv.Eval.MulRelinNew(a, b)
	if err != nil {
		return nil, err
	}
	if err = sv.Eval.Rescale(out, out); err != nil {
		return nil, err
	}
	return out, nil
}

// xor evaluates the Boolean polynomial a+b-2ab without consuming either input.
func xor(sv *mpfhe.Server, a, b *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	ab, err := product(sv, a, b)
	if err != nil {
		return nil, err
	}
	if err = sv.Eval.Mul(ab, -2, ab); err != nil {
		return nil, err
	}
	sum, err := sv.Eval.AddNew(a, b)
	if err != nil {
		return nil, err
	}
	return sv.Eval.AddNew(sum, ab)
}

// addDigits evaluates a three-bit full adder modulo eight on two parties' encrypted inputs.
func addDigits(sv *mpfhe.Server, inputs [2][]*rlwe.Ciphertext) ([]*rlwe.Ciphertext, error) {
	out := make([]*rlwe.Ciphertext, 3)
	var carry *rlwe.Ciphertext
	for bit := 0; bit < 3; bit++ {
		a, b := inputs[0][bit], inputs[1][bit]
		x, err := xor(sv, a, b)
		if err != nil {
			return nil, err
		}
		if carry == nil {
			out[bit] = x
		} else {
			if out[bit], err = xor(sv, x, carry); err != nil {
				return nil, err
			}
		}
		if bit < 2 {
			ab, err := product(sv, a, b)
			if err != nil {
				return nil, err
			}
			if carry == nil {
				carry = ab
			} else {
				xc, err := product(sv, x, carry)
				if err != nil {
					return nil, err
				}
				if carry, err = sv.Eval.AddNew(ab, xc); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

// Evaluate bridges verified inputs through the official Lattigo server and returns one Goldilocks output.
func Evaluate(sv *mpfhe.Server, inputs [2][]Ciphertext, stages map[string]float64) (*mpfhe.GoldCiphertext, error) {
	var boosted [2][]*rlwe.Ciphertext
	scale := new(big.Float).SetPrec(128).Quo(new(big.Float).SetUint64(GoldP), big.NewFloat(sv.MessageRatio))
	for party := range inputs {
		if len(inputs[party]) != 3 {
			return nil, fmt.Errorf("three verified bit planes required")
		}
		for bit, ct := range inputs[party] {
			if !canonical(ct.C0, sv.Gold.N) || !canonical(ct.C1, sv.Gold.N) {
				return nil, fmt.Errorf("noncanonical bridge input")
			}
			gold := &mpfhe.GoldCiphertext{C0: mpfhe.GoldPoly(ct.C0), C1: mpfhe.GoldPoly(ct.C1), Scale: scale}
			start := time.Now()
			low, err := sv.BridgeIn(gold)
			elapsed(stages, "bridge_in", start)
			if err != nil {
				return nil, err
			}
			start = time.Now()
			large, err := sv.RingUp(low)
			elapsed(stages, "ring_up", start)
			if err != nil {
				return nil, err
			}
			start = time.Now()
			high, err := sv.Boost(large)
			elapsed(stages, "boost", start)
			if err != nil {
				return nil, fmt.Errorf("boost party %d bit %d: %w", party, bit, err)
			}
			boosted[party] = append(boosted[party], high)
		}
	}
	start := time.Now()
	sum, err := addDigits(sv, boosted)
	elapsed(stages, "adder", start)
	if err != nil {
		return nil, err
	}
	for bit, ct := range sum {
		start = time.Now()
		if sum[bit], err = sv.Refresh(ct); err != nil {
			return nil, fmt.Errorf("refresh sum bit %d: %w", bit, err)
		}
		elapsed(stages, "refresh", start)
	}
	start = time.Now()
	packed, err := sv.CleanAndPack(sum, 3)
	elapsed(stages, "clean_and_pack", start)
	if err != nil {
		return nil, err
	}
	start = time.Now()
	deflated, err := sv.Deflate(packed)
	elapsed(stages, "deflate", start)
	if err != nil {
		return nil, err
	}
	start = time.Now()
	low, err := sv.RingDown(deflated)
	elapsed(stages, "ring_down", start)
	if err != nil {
		return nil, err
	}
	start = time.Now()
	out, err := sv.BridgeOut(low)
	elapsed(stages, "bridge_out", start)
	return out, err
}
