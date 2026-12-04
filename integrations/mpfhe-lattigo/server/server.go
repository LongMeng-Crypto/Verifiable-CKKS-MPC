package mpfhe

import (
	"fmt"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/dft"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

// Server evaluates on ciphertexts using only public keys. It never
// interacts with the parties (non-interactive bootstrapping).
type Server struct {
	*Setup
	Btp    *bootstrapping.Evaluator
	Eval   *ckks.Evaluator // arithmetic in the large ring, joint relin/Galois keys
	q0p    *rlwe.Evaluator
	down   *rlwe.Evaluator
	keys   *PublicKeys
	decode dft.Matrix
}

// NewServer builds the evaluators from the joint public keys.
func NewServer(s *Setup, pks *PublicKeys) (*Server, error) {
	btp, err := bootstrapping.NewEvaluator(s.Btp, pks.Boot)
	if err != nil {
		return nil, fmt.Errorf("bootstrapping evaluator: %w", err)
	}
	decode, err := dft.NewMatrixFromLiteral(s.Boot, s.DecodeLit, ckks.NewEncoder(s.Boot))
	if err != nil {
		return nil, fmt.Errorf("decode matrix: %w", err)
	}
	return &Server{
		Setup:  s,
		Btp:    btp,
		Eval:   btp.Evaluator,
		q0p:    rlwe.NewEvaluator(s.Q0P, nil),
		down:   rlwe.NewEvaluator(s.Down, nil),
		keys:   pks,
		decode: decode,
	}, nil
}

// RingUp takes a client ciphertext of the small ring and returns the same
// message in the large ring, under the joint large-ring key, still at q0.
func (sv *Server) RingUp(ctLow *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	ct := rlwe.NewCiphertext(sv.Q0P, 1, 0)
	rlwe.SwitchCiphertextRingDegreeNTT(ctLow.El(), nil, ct.El())
	if err := sv.q0p.ApplyEvaluationKey(ct, sv.keys.LowToBig, ct); err != nil {
		return nil, err
	}
	return ct, nil
}

// RingDown takes a level-0 ciphertext whose message lives in the
// coefficients of X^gap and returns it in the small ring under the joint
// small-ring key.
func (sv *Server) RingDown(ct *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	if ct.Level() != 0 {
		return nil, fmt.Errorf("RingDown expects a level-0 ciphertext, got level %d", ct.Level())
	}
	tmp := rlwe.NewCiphertext(sv.Down, 1, 0)
	if err := sv.down.ApplyEvaluationKey(ct, sv.keys.BigToLow, tmp); err != nil {
		return nil, err
	}
	out := rlwe.NewCiphertext(sv.Low, 1, 0)
	rlwe.SwitchCiphertextRingDegreeNTT(tmp.El(), sv.Down.RingQ().AtLevel(0), out.El())
	*out.MetaData = *ct.MetaData
	out.IsBatched = false
	out.LogDimensions = ring.Dimensions{Rows: 0, Cols: sv.Low.LogMaxSlots()}
	return out, nil
}

// Boost is the paper's "small bootstrapping": ModUp, CoeffsToSlots and
// EvalMod, without SlotsToCoeffs. Input: a level-0 large-ring ciphertext
// carrying 2^LogNSmall reals in its coefficients. Output: a high-level
// ciphertext carrying the same reals in its slots (bit-reversed inside each
// half), at the computation scale.
func (sv *Server) Boost(ct *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	ct = ct.CopyNew()
	// Describe the input the way the bootstrapping circuit expects it: a
	// polynomial in X^gap, i.e. a sparsely packed ciphertext with n slots.
	ct.IsBatched = true
	ct.LogDimensions = ring.Dimensions{Rows: 0, Cols: sv.LogSlots}

	ct, _, err := sv.Btp.ScaleDown(ct)
	if err != nil {
		return nil, fmt.Errorf("ScaleDown: %w", err)
	}
	inScale := ct.Scale.Float64()

	if ct, err = sv.Btp.ModUp(ct); err != nil {
		return nil, fmt.Errorf("ModUp: %w", err)
	}
	re, im, err := sv.Btp.CoeffsToSlots(ct)
	if err != nil {
		return nil, fmt.Errorf("CoeffsToSlots: %w", err)
	}
	if im != nil {
		return nil, fmt.Errorf("full packing (LogNSmall = LogN) is not supported")
	}

	// EvalMod returns coeff * (MessageRatio/q0) * (ScalingFactor/MessageRatio)
	// as raw value. Fold the constant that turns this into "value * computation
	// scale" into the polynomial, so no level is spent on it.
	q0 := float64(sv.Boot.Q()[0])
	offset := sv.Btp.Mod1Parameters.ScalingFactor().Float64() / sv.MessageRatio
	trueScale := offset * inScale * sv.MessageRatio / q0
	target := sv.Boot.DefaultScale().Float64()
	if re, err = sv.Btp.EvalModAndScale(re, complex(target/trueScale, 0)); err != nil {
		return nil, fmt.Errorf("EvalMod: %w", err)
	}
	re.Scale = sv.Boot.DefaultScale()
	re.IsBatched = true
	re.LogDimensions = ring.Dimensions{Rows: 0, Cols: sv.LogSlots + 1}
	return re, nil
}

// Deflate is the homomorphic decode: SlotsToCoeffs at the bottom of the
// modulus chain. Output: a level-0 ciphertext (one prime) whose coefficients
// at multiples of gap are the values, ready for RingDown.
func (sv *Server) Deflate(ct *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	if ct.Level() < sv.DecodeLit.LevelQ {
		return nil, fmt.Errorf("Deflate needs level >= %d, got %d", sv.DecodeLit.LevelQ, ct.Level())
	}
	ct = ct.CopyNew()
	sv.Eval.DropLevel(ct, ct.Level()-sv.DecodeLit.LevelQ)
	out, err := sv.Btp.DFTEvaluator.SlotsToCoeffsNew(ct, nil, sv.decode)
	if err != nil {
		return nil, fmt.Errorf("SlotsToCoeffs: %w", err)
	}
	sv.Eval.DropLevel(out, out.Level())
	// The matrices multiplied the values by 2^-GuardBits; fold that into the
	// scale so the ciphertext still carries the same values.
	guard := new(big.Float).SetMantExp(big.NewFloat(1), -sv.GuardBits)
	out.Scale = rlwe.NewScale(new(big.Float).SetPrec(128).Mul(&out.Scale.Value, guard))
	out.IsBatched = false
	return out, nil
}

// Refresh is a full bootstrapping in the order Deflate then Boost
// (SlotsToCoeffs first): slots in, slots out, levels restored.
func (sv *Server) Refresh(ct *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	low, err := sv.Deflate(ct)
	if err != nil {
		return nil, err
	}
	return sv.Boost(low)
}

// cleanup evaluates f(x) = 3x^2 - 2x^3 = x^2 * (3 - 2x), which pulls a value
// near 0 or 1 quadratically closer to it. Without rescale the result stays
// at the input level with scale (input scale)^3.
func (sv *Server) cleanup(x *rlwe.Ciphertext, rescale bool) (*rlwe.Ciphertext, error) {
	y, err := sv.Eval.MulRelinNew(x, x)
	if err != nil {
		return nil, err
	}
	if rescale {
		if err = sv.Eval.Rescale(y, y); err != nil {
			return nil, err
		}
	}
	w := x.CopyNew()
	if err = sv.Eval.Mul(w, -2, w); err != nil {
		return nil, err
	}
	if err = sv.Eval.Add(w, 3, w); err != nil {
		return nil, err
	}
	z, err := sv.Eval.MulRelinNew(y, w)
	if err != nil {
		return nil, err
	}
	if rescale {
		err = sv.Eval.Rescale(z, z)
	}
	return z, err
}

// CleanAndPack turns log2(T) slot ciphertexts of noisy bits (least
// significant first) into one slot ciphertext of exact digits
// d = sum 2^j * bit_j, at scale (q0/T) * 2^GuardBits and at the level Deflate starts from.
//
// The first passes run at the computation scale. The last pass is not
// rescaled until the digits are packed and brought to that scale in one step, so
// its only noise is the rounding of those two rescales.
func (sv *Server) CleanAndPack(bitCts []*rlwe.Ciphertext, passes int) (*rlwe.Ciphertext, error) {
	if 1<<len(bitCts) != sv.T {
		return nil, fmt.Errorf("need log2(T) = %d bit ciphertexts", log2(sv.T))
	}
	if passes < 1 {
		return nil, fmt.Errorf("need at least one cleanup pass")
	}
	last := sv.DecodeLit.LevelQ + 2
	var acc *rlwe.Ciphertext
	for j, x := range bitCts {
		var err error
		for p := 0; p < passes-1; p++ {
			if x, err = sv.cleanup(x, true); err != nil {
				return nil, fmt.Errorf("cleanup pass %d: %w", p+1, err)
			}
		}
		if x.Level() < last {
			return nil, fmt.Errorf("level %d left for the last cleanup pass, need %d", x.Level(), last)
		}
		x = x.CopyNew()
		sv.Eval.DropLevel(x, x.Level()-last)
		if x, err = sv.cleanup(x, false); err != nil {
			return nil, fmt.Errorf("last cleanup pass: %w", err)
		}
		if err = sv.Eval.Mul(x, 1<<j, x); err != nil {
			return nil, err
		}
		if acc == nil {
			acc = x
		} else if err = sv.Eval.Add(acc, x, acc); err != nil {
			return nil, err
		}
	}

	// Multiply by the integer K that makes the scale q0/T after two rescales.
	q := sv.Boot.Q()
	k := new(big.Float).SetPrec(256).Set(&sv.DigitScale.Value)
	k.SetMantExp(k, sv.GuardBits) // enter the deflate GuardBits above the final scale
	k.Mul(k, new(big.Float).SetUint64(q[last]))
	k.Mul(k, new(big.Float).SetUint64(q[last-1]))
	k.Quo(k, &acc.Scale.Value)
	kInt, _ := k.Add(k, big.NewFloat(0.5)).Int(nil)
	if kInt.BitLen() < 20 {
		return nil, fmt.Errorf("scale adjustment too coarse (%d bits); lower the computation scale", kInt.BitLen())
	}
	if err := sv.Eval.Mul(acc, kInt, acc); err != nil {
		return nil, err
	}
	acc.Scale = acc.Scale.Mul(rlwe.NewScale(new(big.Float).SetPrec(256).SetInt(kInt)))
	for i := 0; i < 2; i++ {
		if err := sv.Eval.Rescale(acc, acc); err != nil {
			return nil, err
		}
	}
	return acc, nil
}

func log2(t int) (b int) {
	for ; t > 1; t >>= 1 {
		b++
	}
	return
}
