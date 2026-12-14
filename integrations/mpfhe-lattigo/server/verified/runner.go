package verified

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"mpfhe"
)

type Options struct {
	ServerConfig  string
	ServerLogN    int
	Requests      int
	RequestWarmup int
	Preflight     bool
	RustBin       string
	Output        string
	Profile       string
	Repetitions   int
	Warmup        int
}
type ProofResult struct {
	Party     int            `json:"party"`
	Algorithm string         `json:"algorithm"`
	Prover    map[string]any `json:"prover"`
	Verifier  map[string]any `json:"verifier"`
	Bytes     int64          `json:"proof_bytes"`
}
type RunResult struct {
	SetupSeconds            float64         `json:"setup_seconds,omitempty"`
	SetupPayloads           Payloads        `json:"setup_payloads,omitempty"`
	Requests                []RequestResult `json:"requests,omitempty"`
	Version                 int             `json:"version"`
	Profile                 string          `json:"profile"`
	Proofs                  []ProofResult   `json:"proofs"`
	ServerSetupSeconds      float64         `json:"server_setup_seconds"`
	ServerKeygenSeconds     float64         `json:"server_keygen_seconds"`
	ServerEvaluationSeconds float64         `json:"server_evaluation_seconds"`
	WallSeconds             float64         `json:"wall_seconds"`
	CorrectCoefficients     int             `json:"correct_coefficients"`
	TotalCoefficients       int             `json:"total_coefficients"`
	RayonThreads            string          `json:"rayon_threads"`
	GoThreads               string          `json:"go_threads"`
	Scope                   string          `json:"scope"`
	ServerID                string          `json:"server_id"`
	UnprovedKeyShareEvents  int             `json:"unproved_evaluation_key_share_events"`
}

// rust invokes one isolated party or public verifier process and propagates all failures.
func rust(opt Options, args ...string) error {
	cmd := exec.Command(opt.RustBin, args...)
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
	proofArgs := []string{"--proof", proofPath, "--profile", opt.Profile, "--warmup", fmt.Sprint(opt.Warmup), "--repetitions", fmt.Sprint(opt.Repetitions)}
	proveArgs := append([]string{"prove", "--job", jobPath, "--witness", witnessPath, "--metrics", proverMetrics}, proofArgs...)
	if err := rust(opt, proveArgs...); err != nil {
		return Job{}, nil, nil, err
	}
	var job Job
	if err := ReadJSON(jobPath, &job); err != nil {
		return Job{}, nil, nil, err
	}
	info, err := os.Stat(proofPath)
	if err != nil {
		return Job{}, nil, nil, err
	}
	result := &ProofResult{Party: party, Algorithm: algorithm, Bytes: info.Size()}
	if err := ReadJSON(proverMetrics, &result.Prover); err != nil {
		return Job{}, nil, nil, err
	}
	verify := func(expected Job) error {
		expectedPath := filepath.Join(dir, algorithm+"-expected.json")
		if err := WriteJSON(expectedPath, expected); err != nil {
			return err
		}
		fmt.Printf("[%s] party %d %s: verify\n", opt.Profile, party, algorithm)
		verifyArgs := append([]string{"verify", "--job", expectedPath, "--metrics", verifierMetrics}, proofArgs...)
		if err := rust(opt, verifyArgs...); err != nil {
			return err
		}
		return ReadJSON(verifierMetrics, &result.Verifier)
	}
	return job, verify, result, nil
}

// Run derives server parameters and optionally measures setup and verified requests.
func Run(opt Options) (*RunResult, error) {
	if opt.Profile != "b8" && opt.Profile != "b16" {
		return nil, fmt.Errorf("unsupported FRI profile")
	}
	if opt.Requests < 0 || opt.Requests > 1000 || opt.RequestWarmup < 0 || opt.RequestWarmup > 100 || (opt.Requests == 0 && opt.RequestWarmup != 0) {
		return nil, fmt.Errorf("invalid online request counts")
	}
	if opt.Requests > 0 {
		opt.Repetitions, opt.Warmup = 1, 0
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
	serverCfg := mpfhe.DefaultConfig(2)
	serverCfg.LogMessageRatio = 11
	if opt.ServerLogN != 0 {
		if (opt.ServerLogN != 13 && opt.ServerLogN != 16) || opt.ServerConfig != "" {
			return nil, fmt.Errorf("select server preset 13 or 16 without --server-config")
		}
		serverCfg.LogN = opt.ServerLogN
	}
	if opt.ServerConfig != "" {
		if err := ReadJSON(opt.ServerConfig, &serverCfg); err != nil {
			return nil, err
		}
	}
	if serverCfg.Parties != 2 || serverCfg.LogNSmall != 12 || serverCfg.SmallWeight != 256 || serverCfg.NoiseSigma != 3.2 || serverCfg.NoiseBound != 26 || serverCfg.T != 8 || serverCfg.LogFloodSigma != 55.5 || serverCfg.FloodBoundFactor != 7.2 || serverCfg.LogMessageRatio != 11 {
		return nil, fmt.Errorf("server config must preserve the agreed client parameters and message ratio")
	}
	if serverCfg.LogN > 13 && opt.ServerLogN != 16 {
		return nil, fmt.Errorf("large-ring runs require the reviewed --server-log-n 16 preset")
	}
	setup, err := mpfhe.NewSetup(serverCfg)
	if err != nil {
		return nil, err
	}
	parameters := map[string]any{"schema": "mpfhe-lattigo/server-config/v1", "lattigo_revision": "aacd8b2c0c2c", "config": serverCfg, "full_q": setup.Boot.Q(), "full_p": setup.Boot.P(), "q0p_q": setup.Q0P.Q(), "q0p_p": setup.Q0P.P(),
		"main_secret_weight": 192, "galois_keys": len(setup.GaloisEls), "evalmod_k": setup.Btp.Mod1ParametersLiteral.K, "down_q": setup.Down.Q(), "down_p": setup.Down.P(), "q0": setup.Low.Q()[0], "message_ratio": setup.MessageRatio, "workload": "two-party-three-bit-full-adder-mod8-refresh-clean3"}
	encoded, err := json.Marshal(parameters)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	serverID := hex.EncodeToString(hash[:])
	if err = os.WriteFile(filepath.Join(opt.Output, "parameters.json"), encoded, 0600); err != nil {
		return nil, err
	}
	boot := setup.Boot
	blocks := boot.GetRLWEParameters().BaseRNSDecompositionVectorSize(boot.MaxLevelQ(), boot.MaxLevelP())
	keyBytes := int64(2) * int64(boot.N()) * int64(boot.QCount()+boot.PCount()) * int64(blocks) * 8
	liveKeyBytes := keyBytes * int64(len(setup.GaloisEls)+2)
	resource := map[string]int64{"full_chain_key_bytes": keyBytes, "full_chain_key_payload_lower_bound_bytes": liveKeyBytes}
	if err = WriteJSON(filepath.Join(opt.Output, "resources.json"), resource); err != nil {
		return nil, err
	}
	if opt.Preflight {
		return nil, nil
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
	result := &RunResult{Version: 1, Profile: opt.Profile, ServerSetupSeconds: time.Since(start).Seconds(), TotalCoefficients: setup.Gold.N, RayonThreads: os.Getenv("RAYON_NUM_THREADS"), GoThreads: os.Getenv("GOMAXPROCS"), ServerID: serverID, Scope: "V2 client proofs at 128-bit proven-LDR target; evaluation keys and evaluation are outside proof scope; local testbed orchestrates party processes", SetupPayloads: make(Payloads)}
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
		from := fmt.Sprintf("party%d->coordinator", party)
		result.SetupPayloads.add(from, "gold_pk_share", int64(8*len(job.Statements[0].B)))
		result.SetupPayloads.add(from, "kg_proof", row.Bytes)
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
	var lowSecrets [2]mpfhe.GoldPoly
	for party := range parties {
		var tern []int8
		if err = ReadJSON(filepath.Join(dirs[party], "low-secret.json"), &tern); err != nil {
			return nil, err
		}
		lowSecrets[party] = setup.Gold.FromSmall(tern)
		result.SetupPayloads.add(fmt.Sprintf("coordinator->party%d", party), "registered_gold_key", int64(8*(len(joint.A)+len(joint.B)+len(joint.Shares[0])+len(joint.Shares[1]))))
		if parties[party], err = mpfhe.NewPartyWithLowSecret(setup, party, tern); err != nil {
			return nil, err
		}
	}
	serverStart := time.Now()
	crs := sha256.Sum256([]byte(serverID + cfg.Session))
	pks, err := mpfhe.KeyGenWithRegisteredPublicKey(setup, parties, crs[:], &mpfhe.GoldPublicKey{A: mpfhe.GoldPoly(joint.A), B: mpfhe.GoldPoly(joint.B)}, func(event mpfhe.ShareEvent) {
		direction := fmt.Sprintf("party%d->coordinator", event.Party)
		if event.Protocol == "relin-aggregate" {
			direction = fmt.Sprintf("coordinator->party%d", event.Party)
		} else {
			result.UnprovedKeyShareEvents++
		}
		result.SetupPayloads.add(direction, fmt.Sprintf("%s.round%d", event.Protocol, event.Round), int64(event.Share.BinarySize()))
	})
	if err != nil {
		return nil, err
	}
	server, err := mpfhe.NewServer(setup, pks)
	if err != nil {
		return nil, err
	}
	result.ServerKeygenSeconds = time.Since(serverStart).Seconds()
	result.SetupPayloads.add("coordinator->server", "evaluation_key_bundle", int64(pks.Boot.BinarySize()+pks.LowToBig.BinarySize()+pks.BigToLow.BinarySize()))
	result.SetupSeconds = time.Since(start).Seconds()
	if opt.Requests == 0 {
		row, err := runRequest(opt, server, registry, cfgPath, pkPath, dirs, lowSecrets)
		if err != nil {
			return nil, err
		}
		result.Proofs = append(result.Proofs, row.Proofs...)
		result.CorrectCoefficients = row.CorrectCoefficients
		result.ServerEvaluationSeconds = row.ServerSeconds
	} else {
		for i := 0; i < opt.RequestWarmup+opt.Requests; i++ {
			row, err := runFreshRequest(opt, i, server, registry, pkPath, dirs, lowSecrets)
			if err != nil {
				return nil, err
			}
			if i >= opt.RequestWarmup {
				result.Requests = append(result.Requests, *row)
				result.CorrectCoefficients += row.CorrectCoefficients
				result.ServerEvaluationSeconds += row.ServerSeconds
			}
			if row.CorrectCoefficients != setup.Gold.N {
				return nil, fmt.Errorf("request %d has %d/%d correct outputs", i, row.CorrectCoefficients, setup.Gold.N)
			}
		}
		result.TotalCoefficients *= len(result.Requests)
	}
	result.WallSeconds = time.Since(start).Seconds()
	if err = WriteJSON(filepath.Join(opt.Output, "summary.json"), result); err != nil {
		return nil, err
	}
	if result.CorrectCoefficients != result.TotalCoefficients {
		return result, fmt.Errorf("wrong output: %d/%d coefficients correct", result.CorrectCoefficients, result.TotalCoefficients)
	}
	return result, nil
}

// runFreshRequest reuses verified enrollment and allocates fresh context and files for one request.
func runFreshRequest(opt Options, index int, server *mpfhe.Server, enrollment *Registry, pkPath string, keyDirs [2]string, lowSecrets [2]mpfhe.GoldPoly) (*RequestResult, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	registry := &Registry{cfg: enrollment.cfg, shares: enrollment.shares, joint: enrollment.joint}
	registry.cfg.Request = hex.EncodeToString(nonce[:])
	opt.Output = filepath.Join(opt.Output, fmt.Sprintf("request-%03d", index))
	if err := os.Mkdir(opt.Output, 0700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(opt.Output, "run.json")
	if err := WriteJSON(cfgPath, registry.cfg); err != nil {
		return nil, err
	}
	row, err := runRequest(opt, server, registry, cfgPath, pkPath, keyDirs, lowSecrets)
	if err != nil {
		return nil, err
	}
	return row, WriteJSON(filepath.Join(opt.Output, "request.json"), row)
}

// runRequest measures the verified path from input encryption through joint digit decoding.
func runRequest(opt Options, server *mpfhe.Server, registry *Registry, cfgPath, pkPath string, keyDirs [2]string, lowSecrets [2]mpfhe.GoldPoly) (*RequestResult, error) {
	var dirs [2]string
	for party := range dirs {
		dirs[party] = filepath.Join(opt.Output, fmt.Sprintf("party%d", party))
	}
	result := &RequestResult{Payloads: make(Payloads), ServerStages: make(map[string]float64)}
	var err error
	start := time.Now()
	for party := 0; party < 2; party++ {
		if err = rust(opt, "encrypt", "--config", cfgPath, "--state", filepath.Join(keyDirs[party], "state.json"), "--pk", pkPath, "--out", dirs[party]); err != nil {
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
		result.Payloads.add(fmt.Sprintf("party%d->coordinator", party), "enc_proof", row.Bytes)
		direction := fmt.Sprintf("party%d->server", party)
		for _, statement := range job.Statements {
			result.Payloads.add(direction, "input_ciphertext", int64(8*(len(statement.C0)+len(statement.C1))))
		}
	}
	inputs, err := registry.Inputs()
	if err != nil {
		return nil, err
	}
	serverStart := time.Now()
	gold, err := Evaluate(server, inputs, result.ServerStages)
	if err != nil {
		return nil, err
	}
	result.ServerSeconds = time.Since(serverStart).Seconds()
	for party := range keyDirs {
		result.Payloads.add(fmt.Sprintf("server->party%d", party), "output_ciphertext", int64(gold.BinarySize()))
	}
	final := Ciphertext{C0: []uint64(gold.C0), C1: []uint64(gold.C1)}
	if err = registry.Authorize(final); err != nil {
		return nil, err
	}
	ctPath := filepath.Join(opt.Output, "authorized-output.json")
	if err = WriteJSON(ctPath, final); err != nil {
		return nil, err
	}
	for party := 0; party < 2; party++ {
		if err = rust(opt, "decrypt", "--config", cfgPath, "--state", filepath.Join(keyDirs[party], "state.json"), "--pk", pkPath, "--ciphertext", ctPath, "--out", dirs[party]); err != nil {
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
		from := fmt.Sprintf("party%d->coordinator", party)
		result.Payloads.add(from, "dec_proof", row.Bytes)
		result.Payloads.add(from, "dec_share", int64(8*len(job.Statements[0].D)))
	}
	shares, err := registry.DecryptionShares()
	if err != nil {
		return nil, err
	}
	gs := make([]mpfhe.GoldPoly, len(shares))
	for i := range shares {
		gs[i] = mpfhe.GoldPoly(shares[i])
	}
	decoded := server.CombineDigits(gold, gs)
	result.Seconds = time.Since(start).Seconds()
	var digits [2][]uint8
	for i := range digits {
		if err = ReadJSON(filepath.Join(dirs[i], "digits.json"), &digits[i]); err != nil {
			return nil, err
		}
	}
	expected := make([]int, len(decoded))
	for i, value := range decoded {
		expected[i] = (int(digits[0][i]) + int(digits[1][i])) % server.T
		if value == expected[i] {
			result.CorrectCoefficients++
		}
	}
	if opt.Requests > 0 {
		before, after := gold.C0, gold.C0
		for i, secret := range lowSecrets {
			before = server.Gold.Add(before, server.Gold.Mul(gold.C1, secret))
			after = server.Gold.Add(after, gs[i])
		}
		result.BeforeFlooding = precision(before, expected, server.T)
		result.AfterFlooding = precision(after, expected, server.T)
	}
	fmt.Printf("[%s] verified both ENC and both DEC proofs; %d/%d digit sums correct\n", opt.Profile, result.CorrectCoefficients, len(decoded))
	return result, nil
}
