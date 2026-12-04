package verified

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mpfhe"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type Options struct {
	ServerConfig string
	RustBin      string
	Output       string
	Profile      string
	Repetitions  int
	Warmup       int
}
type ProofResult struct {
	Party     int            `json:"party"`
	Algorithm string         `json:"algorithm"`
	Prover    map[string]any `json:"prover"`
	Verifier  map[string]any `json:"verifier"`
}
type RunResult struct {
	Version                 int           `json:"version"`
	Profile                 string        `json:"profile"`
	Proofs                  []ProofResult `json:"proofs"`
	ServerSetupSeconds      float64       `json:"server_setup_seconds"`
	ServerKeygenSeconds     float64       `json:"server_keygen_seconds"`
	ServerEvaluationSeconds float64       `json:"server_evaluation_seconds"`
	WallSeconds             float64       `json:"wall_seconds"`
	CorrectCoefficients     int           `json:"correct_coefficients"`
	TotalCoefficients       int           `json:"total_coefficients"`
	RayonThreads            string        `json:"rayon_threads"`
	GoThreads               string        `json:"go_threads"`
	Scope                   string        `json:"scope"`
	ServerID                string        `json:"server_id"`
	UnprovedKeyShareEvents  int           `json:"unproved_evaluation_key_share_events"`
}

// rust invokes one isolated party or public verifier process and propagates all failures.
func rust(opt Options, args ...string) error {
	cmd := exec.Command(opt.RustBin, args...)
	cmd.Env = os.Environ()
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Rust %s failed: %w\n%s", args[0], err, output)
	}
	return nil
}

// proof generates one proof and returns a callback that verifies the trusted expected job in a fresh process.
func proof(opt Options, dir, algorithm string, party int) (Job, Verify, *ProofResult, error) {
	fmt.Printf("[%s] party %d %s: prove\n", opt.Profile, party, algorithm)
	jobPath := filepath.Join(dir, algorithm+"-job.json")
	witnessPath := filepath.Join(dir, algorithm+"-witness.json")
	proofPath := filepath.Join(dir, algorithm+".proof")
	proverMetrics := filepath.Join(dir, algorithm+"-prover.json")
	verifierMetrics := filepath.Join(dir, algorithm+"-verifier.json")
	args := []string{"prove", "--job", jobPath, "--witness", witnessPath, "--proof", proofPath, "--metrics", proverMetrics, "--profile", opt.Profile, "--warmup", fmt.Sprint(opt.Warmup), "--repetitions", fmt.Sprint(opt.Repetitions)}
	if err := rust(opt, args...); err != nil {
		return Job{}, nil, nil, err
	}
	var job Job
	if err := ReadJSON(jobPath, &job); err != nil {
		return Job{}, nil, nil, err
	}
	result := &ProofResult{Party: party, Algorithm: algorithm}
	if err := ReadJSON(proverMetrics, &result.Prover); err != nil {
		return Job{}, nil, nil, err
	}
	verify := func(expected Job) error {
		expectedPath := filepath.Join(dir, algorithm+"-expected.json")
		if err := WriteJSON(expectedPath, expected); err != nil {
			return err
		}
		fmt.Printf("[%s] party %d %s: verify\n", opt.Profile, party, algorithm)
		if err := rust(opt, "verify", "--job", expectedPath, "--proof", proofPath, "--metrics", verifierMetrics, "--profile", opt.Profile, "--warmup", fmt.Sprint(opt.Warmup), "--repetitions", fmt.Sprint(opt.Repetitions)); err != nil {
			return err
		}
		return ReadJSON(verifierMetrics, &result.Verifier)
	}
	return job, verify, result, nil
}

// Run executes two key proofs, two three-ciphertext ENC batches, and two exact-output DEC proofs.
func Run(opt Options) (*RunResult, error) {
	if opt.Profile != "b8" && opt.Profile != "b16" {
		return nil, fmt.Errorf("unsupported FRI profile")
	}
	if opt.Repetitions < 1 || opt.Repetitions > 1000 || opt.Warmup < 0 || opt.Warmup > 100 {
		return nil, fmt.Errorf("invalid timing repetitions")
	}
	if _, err := os.Stat(opt.Output); err == nil {
		return nil, fmt.Errorf("output directory already exists; use a fresh run directory")
	}
	if err := os.MkdirAll(opt.Output, 0700); err != nil {
		return nil, err
	}
	start := time.Now()
	setupStart := time.Now()
	serverCfg := mpfhe.DefaultConfig(2)
	serverCfg.LogMessageRatio = 11
	if opt.ServerConfig != "" {
		if err := ReadJSON(opt.ServerConfig, &serverCfg); err != nil {
			return nil, err
		}
	}
	if serverCfg.Parties != 2 || serverCfg.LogNSmall != 12 || serverCfg.SmallWeight != 256 || serverCfg.NoiseSigma != 3.2 || serverCfg.NoiseBound != 26 || serverCfg.T != 8 || serverCfg.LogFloodSigma != 55.5 || serverCfg.FloodBoundFactor != 7.2 || serverCfg.LogMessageRatio != 11 {
		return nil, fmt.Errorf("server config must preserve the agreed client parameters and message ratio")
	}
	if serverCfg.LogN > 13 {
		return nil, fmt.Errorf("larger server configurations require a separately reviewed memory budget; default runner supports LogN<=13")
	}
	setup, err := mpfhe.NewSetup(serverCfg)
	if err != nil {
		return nil, err
	}
	parameters := map[string]any{"schema": "mpfhe-lattigo/server-config/v1", "lattigo_revision": "aacd8b2c0c2c", "config": serverCfg, "full_q": setup.Boot.Q(), "full_p": setup.Boot.P(), "down_q": setup.Down.Q(), "down_p": setup.Down.P(), "q0": setup.Low.Q()[0], "message_ratio": setup.MessageRatio, "workload": "two-party-three-bit-full-adder-mod8-refresh-clean3"}
	encoded, err := json.Marshal(parameters)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	serverID := hex.EncodeToString(hash[:])
	if err = WriteJSON(filepath.Join(opt.Output, "parameters.json"), parameters); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(opt.Output, "run.json")
	if err = rust(opt, "init", "--server-id", serverID, "--out", cfgPath); err != nil {
		return nil, err
	}
	var cfg RunConfig
	if err = ReadJSON(cfgPath, &cfg); err != nil {
		return nil, err
	}
	if cfg.ServerID != serverID {
		return nil, fmt.Errorf("server configuration mismatch")
	}
	registry, err := NewRegistry(cfg)
	if err != nil {
		return nil, err
	}
	result := &RunResult{Version: 1, Profile: opt.Profile, ServerSetupSeconds: time.Since(setupStart).Seconds(), TotalCoefficients: setup.Gold.N, RayonThreads: os.Getenv("RAYON_NUM_THREADS"), GoThreads: os.Getenv("GOMAXPROCS"), ServerID: serverID, Scope: "V2 client proofs at 128-bit proven-LDR target; default Lattigo server parameters are toy and below 128-bit FHE security; evaluation keys and evaluation are unproved; local testbed orchestrates party processes"}
	dirs := [2]string{}
	for party := 0; party < 2; party++ {
		dirs[party] = filepath.Join(opt.Output, fmt.Sprintf("party%d", party))
		if err = rust(opt, "keygen", "--config", cfgPath, "--party", fmt.Sprint(party), "--out", dirs[party]); err != nil {
			return nil, err
		}
		job, verify, row, err := proof(opt, dirs[party], "kg", party)
		if err != nil {
			return nil, err
		}
		if err = registry.AcceptKG(job, party, verify); err != nil {
			return nil, err
		}
		result.Proofs = append(result.Proofs, *row)
	}
	joint, err := registry.JointKey()
	if err != nil {
		return nil, err
	}
	pkPath := filepath.Join(opt.Output, "registered-key.json")
	if err = WriteJSON(pkPath, joint); err != nil {
		return nil, err
	}
	parties := make([]*mpfhe.Party, 2)
	for party := range parties {
		var tern []int8
		if err = ReadJSON(filepath.Join(dirs[party], "low-secret.json"), &tern); err != nil {
			return nil, err
		}
		if parties[party], err = mpfhe.NewPartyWithLowSecret(setup, party, tern); err != nil {
			return nil, err
		}
	}
	serverStart := time.Now()
	pks, err := mpfhe.KeyGenWithRegisteredPublicKey(setup, parties, hash[:], &mpfhe.GoldPublicKey{A: mpfhe.GoldPoly(joint.A), B: mpfhe.GoldPoly(joint.B)}, func(mpfhe.ShareEvent) { result.UnprovedKeyShareEvents++ })
	if err != nil {
		return nil, err
	}
	server, err := mpfhe.NewServer(setup, pks)
	if err != nil {
		return nil, err
	}
	result.ServerKeygenSeconds = time.Since(serverStart).Seconds()
	for party := 0; party < 2; party++ {
		if err = rust(opt, "encrypt", "--config", cfgPath, "--state", filepath.Join(dirs[party], "state.json"), "--pk", pkPath, "--out", dirs[party]); err != nil {
			return nil, err
		}
		job, verify, row, err := proof(opt, dirs[party], "enc", party)
		if err != nil {
			return nil, err
		}
		if err = registry.AcceptENC(job, party, verify); err != nil {
			return nil, err
		}
		result.Proofs = append(result.Proofs, *row)
	}
	inputs, err := registry.Inputs()
	if err != nil {
		return nil, err
	}
	serverStart = time.Now()
	gold, err := Evaluate(server, inputs)
	if err != nil {
		return nil, err
	}
	result.ServerEvaluationSeconds = time.Since(serverStart).Seconds()
	final := Ciphertext{C0: []uint64(gold.C0), C1: []uint64(gold.C1)}
	if err = registry.Authorize(final); err != nil {
		return nil, err
	}
	ctPath := filepath.Join(opt.Output, "authorized-output.json")
	if err = WriteJSON(ctPath, final); err != nil {
		return nil, err
	}
	for party := 0; party < 2; party++ {
		if err = rust(opt, "decrypt", "--config", cfgPath, "--state", filepath.Join(dirs[party], "state.json"), "--pk", pkPath, "--ciphertext", ctPath, "--out", dirs[party]); err != nil {
			return nil, err
		}
		job, verify, row, err := proof(opt, dirs[party], "dec", party)
		if err != nil {
			return nil, err
		}
		if err = registry.AcceptDEC(job, party, verify); err != nil {
			return nil, err
		}
		result.Proofs = append(result.Proofs, *row)
	}
	shares, err := registry.DecryptionShares()
	if err != nil {
		return nil, err
	}
	gs := make([]mpfhe.GoldPoly, len(shares))
	for i := range shares {
		gs[i] = mpfhe.GoldPoly(shares[i])
	}
	decoded := setup.CombineDigits(gold, gs)
	var digits [2][]uint8
	for i := range digits {
		if err = ReadJSON(filepath.Join(dirs[i], "digits.json"), &digits[i]); err != nil {
			return nil, err
		}
	}
	for i, value := range decoded {
		if value == (int(digits[0][i])+int(digits[1][i]))%8 {
			result.CorrectCoefficients++
		}
	}
	result.WallSeconds = time.Since(start).Seconds()
	if err = WriteJSON(filepath.Join(opt.Output, "summary.json"), result); err != nil {
		return nil, err
	}
	if result.CorrectCoefficients != result.TotalCoefficients {
		return result, fmt.Errorf("wrong output: %d/%d coefficients correct", result.CorrectCoefficients, result.TotalCoefficients)
	}
	fmt.Printf("[%s] verified all six proofs; %d/%d digit sums correct\n", opt.Profile, result.CorrectCoefficients, result.TotalCoefficients)
	return result, nil
}
