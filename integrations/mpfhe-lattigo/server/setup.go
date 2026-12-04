// Package mpfhe is a testbed for N-out-of-N multiparty CKKS (Lattigo) with
//   - ring switching between a large evaluation ring and the lowest ring
//     degree that still holds the message, and
//   - the Boosted-Deflation client flow of ePrint 2026/515: the client
//     encrypts raw coefficients under one prime, the server "boosts" with
//     ModUp + CoeffsToSlots + EvalMod, computes on slots, and "deflates" with
//     SlotsToCoeffs so that decryption needs no decoding.
//
// All secret-key material is held as additive shares; every message a party
// would send is passed to a Hook, which is where a verifier attaches.
//
// The parameters used in the tests are small and NOT secure.
package mpfhe

import (
	"fmt"
	"math"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/dft"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
	"github.com/tuneinsight/lattigo/v6/utils"
)

// Config selects the parameters of the testbed.
type Config struct {
	Parties int // number of key-share holders (N-out-of-N)

	LogN      int   // evaluation (large) ring degree
	LogNSmall int   // client (lowest) ring degree; the client packs 2^LogNSmall reals
	LogQ      []int // residual moduli: q0 first, then the computation levels
	LogP      []int // key-switching moduli
	LogScale  int   // computation scale

	// SparseWeight is the Hamming weight of EACH party's share of the sparse
	// ephemeral bootstrapping secret. The joint sparse secret has weight at
	// most Parties*SparseWeight, which is what the EvalMod range K must cover.
	SparseWeight int

	// LogMessageRatio is log2(q0 / client scale). 0 means Lattigo's default.
	LogMessageRatio int

	// Small-ring (Goldilocks) side, from the agreed parameter set.
	SmallWeight      int     // Hamming weight of each party's sparse ternary share
	NoiseSigma       float64 // key generation and encryption noise
	NoiseBound       float64 // its proved bound
	T                int     // digits are integers in [0, T)
	LogFloodSigma    float64 // log2 of each party's flooding std. dev.
	FloodBoundFactor float64 // proved flooding range = factor * sigma

	// DecodeLevels is the number of levels reserved for the final
	// SlotsToCoeffs (homomorphic decode). Must be <= LogNSmall-1.
	DecodeLevels int

	// GuardBits: the deflate turns slot-domain noise into coefficient noise,
	// a gain of about sqrt(small ring degree). To cancel it the digits enter
	// the deflate 2^GuardBits above their final scale and the deflate
	// matrices scale them back down, noise included.
	GuardBits int

	// The key that switches the answer into the small ring is an encryption
	// under the small sparse secret, so its modulus q0*P must stay small
	// (the agreed set judges weight 256 at about 95 bits). LogPDown is the
	// size of that one special prime, DownDigitBits the power-of-two digit
	// size that keeps the key-switch noise low despite the small P.
	LogPDown      int
	DownDigitBits int
}

// DefaultConfig returns the agreed small-ring parameters (N = 4096,
// Goldilocks, weight 256, t = 8, flooding 2^55.5) with a toy large ring.
func DefaultConfig(parties int) Config {
	return Config{
		Parties:   parties,
		LogN:      13, // toy: a secure set needs 16
		LogNSmall: 12,
		// q0 and the next five primes are 60 bits: the last cleanup pass and
		// the deflate run there and need the precision.
		LogQ:             []int{60, 60, 60, 60, 60, 60, 40},
		LogP:             []int{61, 61, 61},
		LogScale:         40,
		SparseWeight:     32,
		DecodeLevels:     3,
		GuardBits:        12,
		LogPDown:         36,
		DownDigitBits:    12,
		SmallWeight:      256,
		NoiseSigma:       3.2,
		NoiseBound:       26,
		T:                8,
		LogFloodSigma:    55.5,
		FloodBoundFactor: 7.2,
	}
}

// Setup holds every public parameter set derived from a Config.
type Setup struct {
	Config

	Btp  bootstrapping.Parameters
	Boot ckks.Parameters // large ring, full modulus chain: where the server computes
	Q0P  rlwe.Parameters // large ring, moduli (q0, p0): ModUp encapsulation and ring switching up
	Down rlwe.Parameters // large ring, moduli (q0, small P): ring switching down
	Low  ckks.Parameters // small ring at Lattigo's q0: the server's end of the bridge
	Gold *GoldRing       // small ring at the Goldilocks prime: client and parties

	LogSlots     int        // bootstrapping slots = 2^(LogNSmall-1)
	MessageRatio float64    // q0 / client scale
	ClientScale  rlwe.Scale // q0 / MessageRatio (after the bridge)
	DigitScale   rlwe.Scale // q0 / T: where a digit sits before the bridge out
	DecodeLit    dft.MatrixLiteral
	GaloisEls    []uint64
}

// NewSetup derives all parameter sets.
func NewSetup(cfg Config) (*Setup, error) {
	if cfg.Parties < 1 {
		return nil, fmt.Errorf("need at least one party")
	}
	if cfg.LogNSmall < 2 || cfg.LogNSmall > cfg.LogN-1 {
		return nil, fmt.Errorf("LogNSmall must be in [2, LogN-1]")
	}
	logSlots := cfg.LogNSmall - 1
	if cfg.DecodeLevels < 1 || cfg.DecodeLevels > logSlots {
		return nil, fmt.Errorf("DecodeLevels must be in [1, LogNSmall-1]")
	}
	if cfg.DecodeLevels+2 >= len(cfg.LogQ) {
		return nil, fmt.Errorf("not enough residual levels for the last cleanup pass and the decode")
	}
	if cfg.SmallWeight > 1<<cfg.LogNSmall {
		return nil, fmt.Errorf("SmallWeight exceeds the small ring degree")
	}

	xs := ring.Ternary{H: 192}
	if h := 1 << (cfg.LogN - 2); h < xs.H {
		xs.H = h
	}

	residual, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN: cfg.LogN, LogQ: cfg.LogQ, LogP: cfg.LogP, LogDefaultScale: cfg.LogScale, Xs: xs,
	})
	if err != nil {
		return nil, fmt.Errorf("residual parameters: %w", err)
	}

	lit := bootstrapping.ParametersLiteral{
		LogN:                  utils.Pointy(cfg.LogN),
		LogSlots:              utils.Pointy(logSlots),
		LogP:                  append(append([]int{}, cfg.LogP...), 61),
		Xs:                    xs,
		EphemeralSecretWeight: utils.Pointy(cfg.SparseWeight),
	}
	if cfg.LogMessageRatio != 0 {
		lit.LogMessageRatio = utils.Pointy(cfg.LogMessageRatio)
	}
	btp, err := bootstrapping.NewParametersFromLiteral(residual, lit)
	if err != nil {
		return nil, fmt.Errorf("bootstrapping parameters: %w", err)
	}
	if cfg.LogMessageRatio == 0 && cfg.LogN < 16 {
		// Same adjustment as Lattigo's insecure "short" example: a smaller
		// ring has a smaller ModUp overflow range, so the message can sit
		// lower under q0.
		btp.Mod1ParametersLiteral.LogMessageRatio += 16 - cfg.LogN
	}

	boot := btp.BootstrappingParameters
	q0 := boot.Q()[0]

	q0p, err := rlwe.NewParametersFromLiteral(rlwe.ParametersLiteral{
		LogN: cfg.LogN, Q: boot.Q()[:1], P: boot.P()[:1], NTTFlag: true,
	})
	if err != nil {
		return nil, fmt.Errorf("q0p parameters: %w", err)
	}

	gen := ring.NewNTTFriendlyPrimesGenerator(uint64(cfg.LogPDown), uint64(2<<cfg.LogN))
	pDown, err := gen.NextAlternatingPrime()
	if err != nil {
		return nil, fmt.Errorf("down prime: %w", err)
	}
	down, err := rlwe.NewParametersFromLiteral(rlwe.ParametersLiteral{
		LogN: cfg.LogN, Q: boot.Q()[:1], P: []uint64{pDown}, NTTFlag: true,
	})
	if err != nil {
		return nil, fmt.Errorf("down parameters: %w", err)
	}

	low, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN: cfg.LogNSmall, Q: []uint64{q0}, LogDefaultScale: cfg.LogScale, Xs: ring.Ternary{P: 2.0 / 3},
	})
	if err != nil {
		return nil, fmt.Errorf("low parameters: %w", err)
	}

	mr := math.Exp2(float64(btp.Mod1ParametersLiteral.LogMessageRatio))

	levels := make([]int, cfg.DecodeLevels)
	for i := range levels {
		levels[i] = 1
	}
	decodeLit := dft.MatrixLiteral{
		Type:         dft.HomomorphicDecode,
		LogSlots:     logSlots,
		Format:       dft.RepackImagAsReal,
		LevelQ:       cfg.DecodeLevels,
		LevelP:       boot.MaxLevelP(),
		LogBSGSRatio: 1,
		Levels:       levels,
		Scaling:      new(big.Float).SetMantExp(big.NewFloat(1), -cfg.GuardBits),
	}

	gal := map[uint64]bool{}
	for _, g := range btp.GaloisElements(boot) {
		gal[g] = true
	}
	for _, g := range decodeLit.GaloisElements(boot) {
		gal[g] = true
	}
	gal[boot.GaloisElementForComplexConjugation()] = true

	return &Setup{
		Config:       cfg,
		Btp:          btp,
		Boot:         boot,
		Q0P:          q0p,
		Down:         down,
		Low:          low,
		LogSlots:     logSlots,
		MessageRatio: mr,
		ClientScale:  rlwe.NewScale(new(big.Float).SetPrec(128).Quo(new(big.Float).SetUint64(q0), big.NewFloat(mr))),
		DigitScale:   rlwe.NewScale(new(big.Float).SetPrec(128).Quo(new(big.Float).SetUint64(q0), big.NewFloat(float64(cfg.T)))),
		Gold:         NewGoldRing(cfg.LogNSmall),
		DecodeLit:    decodeLit,
		GaloisEls:    utils.GetSortedKeys(gal),
	}, nil
}

// Values is the number of real values one client ciphertext carries.
func (s *Setup) Values() int { return 1 << s.LogNSmall }
