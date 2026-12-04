package mpfhe

import (
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

// TestAgreedSet checks the imported one-client server flow against all eight digit values.
func TestAgreedSet(t *testing.T) {
	s, err := NewSetup(DefaultConfig(2))
	if err != nil {
		t.Fatal(err)
	}
	parties := []*Party{NewParty(s, 0), NewParty(s, 1)}
	keys, err := KeyGen(s, parties, []byte("reference-regression-crs"), nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(s, keys)
	if err != nil {
		t.Fatal(err)
	}
	digits := make([]int, s.Gold.N)
	for i := range digits {
		digits[i] = i % 8
	}
	bits := make([]*rlwe.Ciphertext, 3)
	for bit := range bits {
		values := make([]float64, len(digits))
		for i, digit := range digits {
			values[i] = float64((digit >> bit) & 1)
		}
		encrypted, err := s.EncryptGold(keys.Pk, values)
		if err != nil {
			t.Fatal(err)
		}
		low, err := server.BridgeIn(encrypted)
		if err != nil {
			t.Fatal(err)
		}
		large, err := server.RingUp(low)
		if err != nil {
			t.Fatal(err)
		}
		if bits[bit], err = server.Boost(large); err != nil {
			t.Fatal(err)
		}
	}
	packed, err := server.CleanAndPack(bits, 3)
	if err != nil {
		t.Fatal(err)
	}
	deflated, err := server.Deflate(packed)
	if err != nil {
		t.Fatal(err)
	}
	low, err := server.RingDown(deflated)
	if err != nil {
		t.Fatal(err)
	}
	output, err := server.BridgeOut(low)
	if err != nil {
		t.Fatal(err)
	}
	shares := []GoldPoly{s.DecryptionShare(parties[0], output), s.DecryptionShare(parties[1], output)}
	decoded := s.CombineDigits(output, shares)
	for i, expected := range digits {
		if decoded[i] != expected {
			t.Fatalf("coefficient %d: got %d, expected %d", i, decoded[i], expected)
		}
	}
}
