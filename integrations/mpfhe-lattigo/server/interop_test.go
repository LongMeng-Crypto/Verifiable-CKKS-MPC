package mpfhe

import "testing"

// TestImportedSecret checks exact ternary import and rejects invalid weights and coefficients.
func TestImportedSecret(t *testing.T) {
	cfg := DefaultConfig(2)
	cfg.LogN = 7
	cfg.LogNSmall = 6
	cfg.SmallWeight = 8
	cfg.SparseWeight = 8
	s, err := NewSetup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tern := make([]int8, s.Gold.N)
	for i := 0; i < 8; i++ {
		tern[i] = int8(1 - 2*(i%2))
	}
	p, err := NewPartyWithLowSecret(s, 0, tern)
	if err != nil {
		t.Fatal(err)
	}
	expected := s.Gold.FromSmall(tern)
	for i := range expected {
		if p.sLow[i] != expected[i] {
			t.Fatal("secret import changed coefficient")
		}
	}
	bad := append([]int8(nil), tern...)
	bad[0] = 2
	if _, err := NewPartyWithLowSecret(s, 0, bad); err == nil {
		t.Fatal("nonternary import")
	}
	bad = append([]int8(nil), tern...)
	bad[0] = 0
	if _, err := NewPartyWithLowSecret(s, 0, bad); err == nil {
		t.Fatal("wrong weight")
	}
	if _, err := NewPartyWithLowSecret(s, 2, tern); err == nil {
		t.Fatal("wrong party")
	}
}
