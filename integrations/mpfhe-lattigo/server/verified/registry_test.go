package verified

import (
	"errors"
	"strings"
	"testing"
)

// fixture creates deterministic public metadata for registry-only rejection tests.
func fixture(t *testing.T) (*Registry, RunConfig) {
	t.Helper()
	cfg := RunConfig{Version: 1, Parties: 2, Params: Params{N: 4096, H: 256, Kappa: Kappa}, ServerID: strings.Repeat("11", 32), Session: strings.Repeat("22", 32), Request: strings.Repeat("33", 32), KeyID: strings.Repeat("44", 32), A: make([]uint64, 4096)}
	r, err := NewRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r, cfg
}

// testJob constructs a public job for testing application gates without claiming to generate a proof.
func testJob(cfg RunConfig, algorithm string, party int, b []uint64) Job {
	count := 1
	if algorithm == "enc" {
		count = 3
	}
	job := Job{Version: 1}
	for lane := 0; lane < count; lane++ {
		s := Statement{Params: cfg.Params, Algorithm: algorithm, Party: party, Roster: []int{0, 1}, ServerID: cfg.ServerID, Session: cfg.Session, Request: cfg.Request, KeyID: cfg.KeyID, A: clone(cfg.A), B: clone(b), C0: []uint64{}, C1: []uint64{}, D: []uint64{}}
		if algorithm == "keygen" {
			s.Request = strings.Repeat("00", 32)
		}
		if algorithm != "keygen" {
			s.C0 = make([]uint64, cfg.Params.N)
			s.C1 = make([]uint64, cfg.Params.N)
		}
		if algorithm == "enc" {
			bit := lane
			s.BitIndex = &bit
		}
		if algorithm == "dec" {
			s.D = make([]uint64, cfg.Params.N)
		}
		job.Statements = append(job.Statements, s)
	}
	return job
}

// pass is a test double for isolating registry ordering from the real Rust cryptographic tests.
func pass(Job) error { return nil }

// TestRegistryFailClosed rejects missing, duplicate, reordered, and context-mismatched proofs before releasing data.
func TestRegistryFailClosed(t *testing.T) {
	r, cfg := fixture(t)
	zero := make([]uint64, cfg.Params.N)
	if _, err := r.JointKey(); err == nil {
		t.Fatal("missing KG accepted")
	}
	if _, err := r.Inputs(); err == nil {
		t.Fatal("missing ENC accepted")
	}
	if _, err := r.DecryptionShares(); err == nil {
		t.Fatal("missing DEC accepted")
	}
	kg := testJob(cfg, "keygen", 0, zero)
	if err := r.AcceptKG(kg, 0, nil); err == nil {
		t.Fatal("missing verifier accepted")
	}
	reject := func(Job) error { return errors.New("invalid cryptographic proof") }
	if err := r.AcceptKG(kg, 0, reject); err == nil || r.shares[0] != nil {
		t.Fatal("failed KG released")
	}
	if err := r.AcceptKG(kg, 0, pass); err != nil {
		t.Fatal(err)
	}
	if err := r.AcceptKG(kg, 0, pass); err == nil {
		t.Fatal("duplicate KG")
	}
	if err := r.AcceptKG(testJob(cfg, "keygen", 1, zero), 1, pass); err != nil {
		t.Fatal(err)
	}
	pk, err := r.JointKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []func(*Job){
		func(j *Job) { j.Statements[0].Party = 1 }, func(j *Job) { j.Statements[0].Request = strings.Repeat("55", 32) }, func(j *Job) { j.Statements[0].ServerID = strings.Repeat("66", 32) },
		func(j *Job) { j.Statements[1].KeyID = strings.Repeat("77", 32) }, func(j *Job) { j.Statements[2].Params.Kappa = (GoldP - 1) / 8 }, func(j *Job) { j.Statements[0].C0[0] = GoldP },
		func(j *Job) { j.Statements[0].B[0] = 1 }, func(j *Job) { j.Statements[0], j.Statements[1] = j.Statements[1], j.Statements[0] }, func(j *Job) { j.Statements[1] = j.Statements[0] },
		func(j *Job) { j.Statements = j.Statements[:2] }, func(j *Job) { j.Statements[0].Roster = []int{1, 0} },
	} {
		job := testJob(cfg, "enc", 0, pk.B)
		mutation(&job)
		called := false
		if err := r.AcceptENC(job, 0, func(Job) error { called = true; return nil }); err == nil || called {
			t.Fatal("bad ENC context reached verifier")
		}
	}
	enc := testJob(cfg, "enc", 0, pk.B)
	if err := r.AcceptENC(enc, 0, reject); err == nil || r.inputs[0] != nil {
		t.Fatal("failed ENC released")
	}
	if err := r.AcceptENC(enc, 0, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Inputs(); err == nil {
		t.Fatal("one ENC enough")
	}
	if err := r.AcceptENC(testJob(cfg, "enc", 1, pk.B), 1, pass); err != nil {
		t.Fatal(err)
	}
	ct := Ciphertext{clone(zero), clone(zero)}
	if err := r.Authorize(ct); err != nil {
		t.Fatal(err)
	}
	dec := testJob(cfg, "dec", 0, pk.Shares[0])
	dec.Statements[0].C0[0] = 1
	if err := r.AcceptDEC(dec, 0, pass); err == nil {
		t.Fatal("wrong final C0 accepted")
	}
	dec = testJob(cfg, "dec", 0, pk.Shares[0])
	dec.Statements[0].C1[0] = 1
	if err := r.AcceptDEC(dec, 0, pass); err == nil {
		t.Fatal("wrong final C1 accepted")
	}
	dec = testJob(cfg, "dec", 0, pk.Shares[0])
	if err := r.AcceptDEC(dec, 0, reject); err == nil || r.decryptions[0] != nil {
		t.Fatal("failed DEC released")
	}
	if err := r.AcceptDEC(dec, 0, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DecryptionShares(); err == nil {
		t.Fatal("one DEC enough")
	}
	if err := r.AcceptDEC(testJob(cfg, "dec", 1, pk.Shares[1]), 1, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DecryptionShares(); err != nil {
		t.Fatal(err)
	}
}

// TestKeyRegistrationReuse admits the same key proof context under a different online request.
func TestKeyRegistrationReuse(t *testing.T) {
	_, cfg := fixture(t)
	keyJob := testJob(cfg, "keygen", 0, make([]uint64, cfg.Params.N))
	oldEnc := testJob(cfg, "enc", 0, make([]uint64, cfg.Params.N))
	cfg.Request = strings.Repeat("ab", 32)
	r, err := NewRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.AcceptKG(keyJob, 0, pass); err != nil {
		t.Fatal(err)
	}
	if err = r.AcceptKG(testJob(cfg, "keygen", 1, make([]uint64, cfg.Params.N)), 1, pass); err != nil {
		t.Fatal(err)
	}
	if _, err = r.JointKey(); err != nil {
		t.Fatal(err)
	}
	if err = r.AcceptENC(oldEnc, 0, pass); err == nil {
		t.Fatal("cross-request ENC replay accepted")
	}
}
