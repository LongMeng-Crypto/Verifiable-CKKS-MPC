package mpfhe

import (
	"math"
	"math/big"
	"math/rand"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

// idealPhase computes c0 + c1*s with the SUM of the parties' shares.
// Test-only: no party could do this. It is how the noise is measured.
func idealPhase(s *Setup, parties []*Party, ct *GoldCiphertext) GoldPoly {
	sk := make(GoldPoly, s.Gold.N)
	for _, p := range parties {
		sk = s.Gold.Add(sk, p.sLow)
	}
	return s.Gold.Add(ct.C0, s.Gold.Mul(ct.C1, sk))
}

// errors returns phase - digit*scale, centred, per coefficient.
func digitErrors(phase GoldPoly, digits []int, scale *big.Float) []float64 {
	out := make([]float64, len(phase))
	for i, d := range digits {
		e := new(big.Float).SetPrec(128).Mul(scale, big.NewFloat(float64(d)))
		ei, _ := e.Add(e, big.NewFloat(0.5)).Int(nil)
		ei.Mod(ei, new(big.Int).SetUint64(GoldP))
		out[i] = float64(gCenter(gSub(phase[i], ei.Uint64())))
	}
	return out
}

func maxLog2(v []float64) float64 {
	m := 0.0
	for _, x := range v {
		m = math.Max(m, math.Abs(x))
	}
	return math.Log2(m)
}

func stdLog2(v []float64) float64 {
	var s float64
	for _, x := range v {
		s += x * x
	}
	return 0.5 * math.Log2(s/float64(len(v)))
}

func testDigits(t *testing.T, cfg Config, refresh ...bool) []float64 {
	s, err := NewSetup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parties := make([]*Party, cfg.Parties)
	for i := range parties {
		parties[i] = NewParty(s, i)
	}
	type stat struct{ count, bytes int }
	stats := map[string]*stat{}
	hook := func(e ShareEvent) {
		if stats[e.Protocol] == nil {
			stats[e.Protocol] = &stat{}
		}
		stats[e.Protocol].count++
		stats[e.Protocol].bytes += e.Share.BinarySize()
	}

	t0 := time.Now()
	pks, err := KeyGen(s, parties, []byte("testbed-crs"), hook)
	if err != nil {
		t.Fatal(err)
	}
	q0 := s.Boot.Q()[0]
	t.Logf("parties=%d  large ring 2^%d (%d primes, logQP=%.0f)  small ring %d  q0=%.1f bits  galois keys=%d  keygen=%v",
		cfg.Parties, cfg.LogN, s.Boot.QCount(), s.Boot.LogQP(), s.Gold.N, math.Log2(float64(q0)), len(s.GaloisEls), time.Since(t0).Round(time.Millisecond))

	sv, err := NewServer(s, pks)
	if err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewSource(7))
	nb := log2(cfg.T)
	digits := make([]int, s.Gold.N)
	bitVals := make([][]float64, nb)
	for j := range bitVals {
		bitVals[j] = make([]float64, s.Gold.N)
	}
	for i := range digits {
		digits[i] = rng.Intn(cfg.T)
		for j := 0; j < nb; j++ {
			bitVals[j][i] = float64(digits[i] >> j & 1)
		}
	}

	var tBoost, tClean, tDeflate time.Duration
	run := func() *GoldCiphertext {
		boosted := make([]*rlwe.Ciphertext, nb)
		for j := range boosted {
			ct, err := s.EncryptGold(pks.Pk, bitVals[j]) // client
			if err != nil {
				t.Fatal(err)
			}
			low, err := sv.BridgeIn(ct)
			if err != nil {
				t.Fatal(err)
			}
			big, err := sv.RingUp(low)
			if err != nil {
				t.Fatal(err)
			}
			t1 := time.Now()
			if boosted[j], err = sv.Boost(big); err != nil {
				t.Fatal(err)
			}
			tBoost = time.Since(t1)
			if len(refresh) > 0 && refresh[0] {
				// a full bootstrapping in between: deflate, then boost again
				if boosted[j], err = sv.Refresh(boosted[j]); err != nil {
					t.Fatal(err)
				}
			}
		}
		t1 := time.Now()
		packed, err := sv.CleanAndPack(boosted, 3)
		if err != nil {
			t.Fatal(err)
		}
		tClean = time.Since(t1)
		t1 = time.Now()
		defl, err := sv.Deflate(packed)
		if err != nil {
			t.Fatal(err)
		}
		tDeflate = time.Since(t1)
		low, err := sv.RingDown(defl)
		if err != nil {
			t.Fatal(err)
		}
		out, err := sv.BridgeOut(low)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	out1 := run()
	out2 := run() // same digits, fresh client randomness

	// Noise at decryption, before flooding.
	e1 := digitErrors(idealPhase(s, parties, out1), digits, out1.Scale)
	e2 := digitErrors(idealPhase(s, parties, out2), digits, out2.Scale)
	diff := make([]float64, len(e1))
	for i := range diff {
		diff[i] = (e1[i] - e2[i]) / math.Sqrt2
	}
	gap := new(big.Float).Quo(new(big.Float).SetUint64(GoldP), big.NewFloat(float64(cfg.T)))
	offGrid := digitErrors(idealPhase(s, parties, out1), digits, gap)
	t.Logf("noise at decryption: max 2^%.1f, std 2^%.1f   (agreed set assumes B_e = 2^14)", maxLog2(e1), stdLog2(e1))
	t.Logf("  part that changes between runs: max 2^%.1f, std 2^%.1f", maxLog2(diff), stdLog2(diff))
	t.Logf("  distance from the exact grid d*p/%d: max 2^%.1f", cfg.T, maxLog2(offGrid))

	// Joint decryption with the agreed flooding.
	shares := make([]GoldPoly, len(parties))
	for i, p := range parties {
		shares[i] = s.DecryptionShare(p, out1)
		hook(ShareEvent{"decrypt", 1, p.ID, shares[i]})
	}
	got := s.CombineDigits(out1, shares)
	wrong := 0
	for i := range digits {
		if got[i] != digits[i] {
			wrong++
		}
	}
	t.Logf("joint decryption with flooding 2^%.1f: %d of %d digits wrong", cfg.LogFloodSigma, wrong, len(digits))
	if wrong != 0 {
		t.Errorf("%d wrong digits", wrong)
	}

	t.Logf("timings: boost=%v (per input) cleanup+pack=%v deflate=%v", tBoost.Round(time.Millisecond), tClean.Round(time.Millisecond), tDeflate.Round(time.Millisecond))
	t.Logf("client ciphertext: %d bytes in, %d bytes out", out1.BinarySize(), out1.BinarySize())
	for _, name := range []string{"pk", "evk:low->big", "evk:big->low", "evk:dense->sparse", "evk:sparse->dense", "relin", "galois", "decrypt"} {
		if st := stats[name]; st != nil {
			t.Logf("shares %-18s count=%-4d avg=%d bytes", name, st.count, st.bytes/st.count)
		}
	}
	return e1
}

// The agreed set: 2 parties, N = 4096, Goldilocks, t = 8, flooding 2^55.5.
func TestAgreedSet(t *testing.T) { testDigits(t, DefaultConfig(2)) }

// Runs the agreed set twice with independent parties and keys but the same
// digits. Whatever part of the noise survives the change of keys does not
// depend on any secret, so the flooding does not have to hide it.
func TestNoiseAcrossKeys(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	a := testDigits(t, DefaultConfig(2))
	b := testDigits(t, DefaultConfig(2))
	diff := make([]float64, len(a))
	for i := range diff {
		diff[i] = (a[i] - b[i]) / math.Sqrt2
	}
	t.Logf("ACROSS KEYS: total max 2^%.1f; part that changes with the keys: max 2^%.1f, std 2^%.1f", maxLog2(a), maxLog2(diff), stdLog2(diff))
}

// A small ring of 64 for a fast check of the same flow.
func TestQuick(t *testing.T) {
	cfg := DefaultConfig(2)
	cfg.LogNSmall = 6
	cfg.SmallWeight = 32
	testDigits(t, cfg)
}

// Same set with a larger evaluation ring, to see how the noise moves.
func TestAgreedSetLogN14(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	cfg := DefaultConfig(2)
	cfg.LogN = 14
	testDigits(t, cfg)
}

// Same flow with a full refresh (deflate, then boost) after the first boost.
func TestRefresh(t *testing.T) {
	cfg := DefaultConfig(2)
	cfg.LogNSmall = 6
	cfg.SmallWeight = 32
	testDigits(t, cfg, true)
}
