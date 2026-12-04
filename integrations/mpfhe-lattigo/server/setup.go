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

type Config struct {
	Parties int

	LogN      int
	LogNSmall int
	LogQ      []int
	LogP      []int
	LogScale  int

	SparseWeight int

	LogMessageRatio int

	SmallWeight      int
	NoiseSigma       float64
	NoiseBound       float64
	T                int
	LogFloodSigma    float64
	FloodBoundFactor float64

	DecodeLevels int

	GuardBits int

	LogPDown      int
	DownDigitBits int
}

// DefaultConfig returns the agreed client parameters and the default toy server configuration.
func DefaultConfig(parties int) Config {
	return Config{
		Parties:   parties,
		LogN:      13,
		LogNSmall: 12,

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

type Setup struct {
	Config

	Btp  bootstrapping.Parameters
	Boot ckks.Parameters
	Q0P  rlwe.Parameters
	Down rlwe.Parameters
	Low  ckks.Parameters
	Gold *GoldRing

	LogSlots     int
	MessageRatio float64
	ClientScale  rlwe.Scale
	DigitScale   rlwe.Scale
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
