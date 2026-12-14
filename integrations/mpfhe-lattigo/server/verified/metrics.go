package verified

import (
	"math"
	"math/bits"
	"time"

	"mpfhe"
)

type Payload struct {
	Messages int   `json:"messages"`
	Bytes    int64 `json:"bytes"`
}

type Payloads map[string]Payload

// add records one payload under its sender, recipient, and message kind.
func (p Payloads) add(direction, kind string, size int64) {
	key := direction + "/" + kind
	v := p[key]
	v.Messages++
	v.Bytes += size
	p[key] = v
}

type Precision struct {
	MaxAbs float64 `json:"max_abs_digit"`
	RMSE   float64 `json:"rmse_digit"`
}

// precision measures centered error in digit units without subtracting large floating-point coefficients.
func precision(phase mpfhe.GoldPoly, expected []int, base int) Precision {
	var max, squares float64
	for i, coefficient := range phase {
		hi, lo := bits.Mul64(coefficient, uint64(base))
		whole, remainder := bits.Div64(hi, lo, GoldP)
		delta := int(whole) - expected[i]
		fraction := float64(remainder) / float64(GoldP)
		if remainder > GoldP/2 {
			delta++
			fraction = -float64(GoldP-remainder) / float64(GoldP)
		}
		delta = (delta%base + base) % base
		e := float64(delta) + fraction
		if e >= float64(base)/2 {
			e -= float64(base)
		}
		max = math.Max(max, math.Abs(e))
		squares += e * e
	}
	return Precision{MaxAbs: max, RMSE: math.Sqrt(squares / float64(len(phase)))}
}

type RequestResult struct {
	Proofs              []ProofResult      `json:"proofs"`
	ServerSeconds       float64            `json:"server_evaluation_seconds"`
	ServerStages        map[string]float64 `json:"server_stages_seconds"`
	Seconds             float64            `json:"seconds"`
	CorrectCoefficients int                `json:"correct_coefficients"`
	BeforeFlooding      Precision          `json:"before_flooding"`
	AfterFlooding       Precision          `json:"after_flooding"`
	Payloads            Payloads           `json:"payloads"`
}

// elapsed adds one invocation to its server phase total.
func elapsed(stages map[string]float64, label string, start time.Time) {
	stages[label] += time.Since(start).Seconds()
}
