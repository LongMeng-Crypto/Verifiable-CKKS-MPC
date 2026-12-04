package verified

import (
	"fmt"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"math/big"
	"mpfhe"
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
	for bit := range out {
		refreshed, err := sv.Refresh(out[bit])
		if err != nil {
			return nil, fmt.Errorf("refresh sum bit %d: %w", bit, err)
		}
		out[bit] = refreshed
	}
	return out, nil
}

// Evaluate bridges verified inputs through the official Lattigo server and returns one Goldilocks output.
func Evaluate(sv *mpfhe.Server, inputs [2][]Ciphertext) (*mpfhe.GoldCiphertext, error) {
	var boosted [2][]*rlwe.Ciphertext
	for party := range inputs {
		if len(inputs[party]) != 3 {
			return nil, fmt.Errorf("three verified bit planes required")
		}
		for bit, ct := range inputs[party] {
			if !canonical(ct.C0, sv.Gold.N) || !canonical(ct.C1, sv.Gold.N) {
				return nil, fmt.Errorf("noncanonical bridge input")
			}
			scale := new(big.Float).SetPrec(128).Quo(new(big.Float).SetUint64(GoldP), big.NewFloat(2048))
			gold := &mpfhe.GoldCiphertext{C0: mpfhe.GoldPoly(ct.C0), C1: mpfhe.GoldPoly(ct.C1), Scale: scale}
			low, err := sv.BridgeIn(gold)
			if err != nil {
				return nil, err
			}
			large, err := sv.RingUp(low)
			if err != nil {
				return nil, err
			}
			high, err := sv.Boost(large)
			if err != nil {
				return nil, fmt.Errorf("boost party %d bit %d: %w", party, bit, err)
			}
			boosted[party] = append(boosted[party], high)
		}
	}
	sum, err := addDigits(sv, boosted)
	if err != nil {
		return nil, err
	}
	packed, err := sv.CleanAndPack(sum, 3)
	if err != nil {
		return nil, err
	}
	deflated, err := sv.Deflate(packed)
	if err != nil {
		return nil, err
	}
	low, err := sv.RingDown(deflated)
	if err != nil {
		return nil, err
	}
	return sv.BridgeOut(low)
}
