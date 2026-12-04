package verified

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
)

const GoldP uint64 = 18446744069414584321
const Kappa uint64 = (GoldP - 1) / 2048

type Params struct {
	N     int    `json:"n"`
	H     int    `json:"h"`
	Kappa uint64 `json:"kappa"`
}
type RunConfig struct {
	Version  int      `json:"version"`
	Params   Params   `json:"params"`
	Parties  int      `json:"parties"`
	ServerID string   `json:"server_id"`
	Session  string   `json:"session"`
	Request  string   `json:"request"`
	KeyID    string   `json:"key_id"`
	A        []uint64 `json:"a"`
}
type Statement struct {
	Params    Params   `json:"params"`
	Algorithm string   `json:"algorithm"`
	Party     int      `json:"party"`
	Roster    []int    `json:"roster"`
	ServerID  string   `json:"server_id"`
	Session   string   `json:"session"`
	Request   string   `json:"request"`
	KeyID     string   `json:"key_id"`
	BitIndex  *int     `json:"bit_index"`
	A         []uint64 `json:"a"`
	B         []uint64 `json:"b"`
	C0        []uint64 `json:"c0"`
	C1        []uint64 `json:"c1"`
	D         []uint64 `json:"d"`
}
type Job struct {
	Version    int         `json:"version"`
	Statements []Statement `json:"statements"`
}
type PublicKey struct {
	A      []uint64   `json:"a"`
	B      []uint64   `json:"b"`
	Shares [][]uint64 `json:"shares"`
	KeyID  string     `json:"key_id"`
}
type Ciphertext struct {
	C0 []uint64 `json:"c0"`
	C1 []uint64 `json:"c1"`
}
type Verify func(Job) error
type Registry struct {
	cfg         RunConfig
	shares      [2][]uint64
	joint       []uint64
	inputs      [2][]Ciphertext
	final       *Ciphertext
	decryptions [2][]uint64
}

// ReadJSON decodes a bounded typed file and rejects unknown fields and trailing tokens.
func ReadJSON(path string, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 64*1024*1024 {
		return fmt.Errorf("JSON file exceeds 64 MiB")
	}
	dec := json.NewDecoder(io.LimitReader(f, 64*1024*1024+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return fmt.Errorf("%s: trailing JSON", path)
	}
	return nil
}

// WriteJSON writes a party-local or public artifact using owner-only file permissions.
func WriteJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// canonical checks every coefficient and the exact ring dimension.
func canonical(poly []uint64, n int) bool {
	if len(poly) != n {
		return false
	}
	for _, v := range poly {
		if v >= GoldP {
			return false
		}
	}
	return true
}

// equal compares ordered canonical coefficient vectors.
func equal(a, b []uint64) bool { return reflect.DeepEqual(a, b) }

// clone returns an independently owned polynomial.
func clone(a []uint64) []uint64 { return append([]uint64{}, a...) }

// NewRegistry anchors the accepted proofs to a fixed two-party run and server configuration.
func NewRegistry(cfg RunConfig) (*Registry, error) {
	if cfg.Version != 1 || cfg.Parties != 2 || cfg.Params.N != 4096 || cfg.Params.H != 256 || cfg.Params.Kappa != Kappa || !canonical(cfg.A, cfg.Params.N) {
		return nil, fmt.Errorf("unsupported client configuration")
	}
	for _, id := range []string{cfg.ServerID, cfg.Session, cfg.Request, cfg.KeyID} {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != id {
			return nil, fmt.Errorf("invalid run identifier")
		}
	}
	cfg.A = clone(cfg.A)
	return &Registry{cfg: cfg}, nil
}

// validate checks all expected roles, metadata, registered keys, and exact ciphertexts before proof verification.
func (r *Registry) validate(job Job, algorithm string, party int) error {
	count := 1
	if algorithm == "enc" {
		count = 3
	}
	if party < 0 || party >= 2 || job.Version != 1 || len(job.Statements) != count {
		return fmt.Errorf("invalid proof role or instance count")
	}
	expectedRequest := r.cfg.Request
	if algorithm == "keygen" {
		expectedRequest = strings.Repeat("00", 32)
	}
	for lane, s := range job.Statements {
		if s.Params != r.cfg.Params || s.Algorithm != algorithm || s.Party != party || !reflect.DeepEqual(s.Roster, []int{0, 1}) || s.ServerID != r.cfg.ServerID || s.Session != r.cfg.Session || s.Request != expectedRequest || s.KeyID != r.cfg.KeyID || !equal(s.A, r.cfg.A) || !canonical(s.B, r.cfg.Params.N) {
			return fmt.Errorf("wrong proof context, key, or party")
		}
		if algorithm == "enc" {
			if s.BitIndex == nil || *s.BitIndex != lane || !equal(s.B, r.joint) || !canonical(s.C0, r.cfg.Params.N) || !canonical(s.C1, r.cfg.Params.N) || len(s.D) != 0 {
				return fmt.Errorf("invalid ENC lane or key")
			}
		} else if s.BitIndex != nil {
			return fmt.Errorf("unexpected bit lane")
		}
		if algorithm == "keygen" && (len(s.C0) != 0 || len(s.C1) != 0 || len(s.D) != 0) {
			return fmt.Errorf("invalid KG payload")
		}
		if algorithm == "dec" {
			if r.final == nil || !equal(s.B, r.shares[party]) || !equal(s.C0, r.final.C0) || !equal(s.C1, r.final.C1) || !canonical(s.D, r.cfg.Params.N) {
				return fmt.Errorf("unauthorized DEC ciphertext or key")
			}
		}
	}
	return nil
}

// AcceptKG registers one public share only after successful cryptographic verification.
func (r *Registry) AcceptKG(job Job, party int, verify Verify) error {
	if err := r.validate(job, "keygen", party); err != nil {
		return err
	}
	if r.shares[party] != nil {
		return fmt.Errorf("duplicate KG proof")
	}
	if verify == nil {
		return fmt.Errorf("missing verifier")
	}
	if err := verify(job); err != nil {
		return err
	}
	r.shares[party] = clone(job.Statements[0].B)
	return nil
}

// JointKey aggregates the verified public shares once the complete roster has registered.
func (r *Registry) JointKey() (*PublicKey, error) {
	for _, s := range r.shares {
		if s == nil {
			return nil, fmt.Errorf("missing KG proof")
		}
	}
	b := make([]uint64, r.cfg.Params.N)
	for _, s := range r.shares {
		for j, v := range s {
			if b[j] >= GoldP-v {
				b[j] -= GoldP - v
			} else {
				b[j] += v
			}
		}
	}
	r.joint = clone(b)
	return &PublicKey{A: clone(r.cfg.A), B: b, Shares: [][]uint64{clone(r.shares[0]), clone(r.shares[1])}, KeyID: r.cfg.KeyID}, nil
}

// AcceptENC registers all three ordered ciphertexts only after their single batch proof passes.
func (r *Registry) AcceptENC(job Job, party int, verify Verify) error {
	if r.joint == nil {
		return fmt.Errorf("key not registered")
	}
	if err := r.validate(job, "enc", party); err != nil {
		return err
	}
	if r.inputs[party] != nil {
		return fmt.Errorf("duplicate ENC proof")
	}
	if verify == nil {
		return fmt.Errorf("missing verifier")
	}
	if err := verify(job); err != nil {
		return err
	}
	for _, s := range job.Statements {
		r.inputs[party] = append(r.inputs[party], Ciphertext{clone(s.C0), clone(s.C1)})
	}
	return nil
}

// Inputs releases both parties' ciphertexts to the public bridge after both ENC proofs pass.
func (r *Registry) Inputs() ([2][]Ciphertext, error) {
	var out [2][]Ciphertext
	for i := range out {
		if len(r.inputs[i]) != 3 {
			return out, fmt.Errorf("missing ENC batch proof")
		}
		for _, ct := range r.inputs[i] {
			out[i] = append(out[i], Ciphertext{clone(ct.C0), clone(ct.C1)})
		}
	}
	return out, nil
}

// Authorize fixes the exact final ciphertext for this request before any decryption share is accepted.
func (r *Registry) Authorize(ct Ciphertext) error {
	if _, err := r.Inputs(); err != nil {
		return err
	}
	if r.final != nil || !canonical(ct.C0, r.cfg.Params.N) || !canonical(ct.C1, r.cfg.Params.N) {
		return fmt.Errorf("invalid or duplicate output authorization")
	}
	r.final = &Ciphertext{clone(ct.C0), clone(ct.C1)}
	return nil
}

// AcceptDEC stores one exact authorized decryption share only after its key-reopening proof passes.
func (r *Registry) AcceptDEC(job Job, party int, verify Verify) error {
	if err := r.validate(job, "dec", party); err != nil {
		return err
	}
	if r.decryptions[party] != nil {
		return fmt.Errorf("duplicate DEC proof")
	}
	if verify == nil {
		return fmt.Errorf("missing verifier")
	}
	if err := verify(job); err != nil {
		return err
	}
	r.decryptions[party] = clone(job.Statements[0].D)
	return nil
}

// DecryptionShares releases shares for combination only after the entire roster has verified.
func (r *Registry) DecryptionShares() ([][]uint64, error) {
	if r.final == nil {
		return nil, fmt.Errorf("missing authorized output")
	}
	var out [][]uint64
	for _, s := range r.decryptions {
		if s == nil {
			return nil, fmt.Errorf("missing DEC proof")
		}
		out = append(out, clone(s))
	}
	return out, nil
}
