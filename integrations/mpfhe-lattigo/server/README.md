# mpfhe: multiparty CKKS testbed

Two-sided design:

- Client and parties work in the small ring (N = 4096) over the Goldilocks
  prime. Encryption, key shares, decryption shares and their proofs live here.
  `gold.go` is a plain reference for this side; the Plonky3 prototype replaces it.
- The server works in a large ring with Lattigo v6 (commit aacd8b2c0c2c) on
  Lattigo's own primes: ring switching, Boosted-Deflation, non-interactive
  bootstrapping under the joint key.
- A public, key-free bridge (modulus switch) connects the two.

N-out-of-N additive key shares, semi-honest. The small-ring side uses the
agreed parameter set. The large ring in the tests is a toy (2^13 or 2^14);
a secure set needs 2^16.

## Run

    go get github.com/tuneinsight/lattigo/v6@aacd8b2c0c2c
    go mod tidy
    go test -v .            # about 2 minutes
    go test -v -short .     # agreed set, quick set and refresh only

## Flow

    client   EncryptGold    reals -> coefficients, N=4096, Goldilocks, joint pk
    server   BridgeIn       Goldilocks -> q0 (modulus switch)
    server   RingUp         small ring -> large ring (joint switching key)
    server   Boost          ModUp + CoeffsToSlots + EvalMod (small bootstrapping)
    server   ...            arithmetic on slots (sv.Eval); Refresh = Deflate + Boost
    server   CleanAndPack   3x^2 - 2x^3 passes on bits, pack digits d in [0, t)
    server   Deflate        SlotsToCoeffs down to q0, digits at q0/t
    server   RingDown       large ring -> small ring (joint switching key)
    server   BridgeOut      q0 -> Goldilocks
    parties  DecryptionShare   h_i = c1*s_i + flooding
    receiver CombineDigits     c0 + sum h_i, round to multiples of p/t

## Files

    setup.go    Config and derived parameter sets
    party.go    one party's secret shares; Hook / ShareEvent
    keygen.go   joint generation of every public key
    server.go   RingUp, Boost, CleanAndPack, Deflate, Refresh, RingDown
    bridge.go   BridgeIn, BridgeOut
    gold.go     Goldilocks ring, encryption, decryption shares, receiver

## Where a verifier attaches

Every share a party produces goes through the Hook passed to KeyGen, tagged
with protocol, round and party; decryption shares are returned one by one by
DecryptionShare. The server's steps use public data only.

## Measured (2 parties, agreed set, flooding 2^55.5)

    noise at decryption that depends on keys or randomness:  max 2^9.1
    noise that is the same for any keys (digits + public constants): max 2^15.6
    digits wrong after joint decryption: 0 of 4096

## Design points

- GuardBits: SlotsToCoeffs turns slot noise into coefficient noise with a gain
  of about sqrt(4096). The digits enter the deflate 2^12 above their final
  scale and the matrices scale them back, noise included.
- The last cleanup pass is not rescaled until the digits are packed, so the
  only noise after the cleanup is rescale rounding.
- The big->low switching key is an encryption under the small sparse secret.
  Its modulus is q0 times one 36-bit prime (96 bits), with 12-bit digits.
- One small sparse ternary share per party is used on both sides of the bridge.

## Open points

- gold.go samplers are not cryptographic-grade.
- Large-ring key shares use Lattigo's defaults (ternary, weight 192, sigma 3.2).
- Each party's share of the sparse bootstrapping secret has weight 32; the
  joint weight must stay within the EvalMod range (fine up to 6 parties).
- Slots after Boost are two halves, each bit-reversed. Element-wise operations
  are unaffected; rotations must account for it.
- The test feeds bits as three client ciphertexts. A real circuit produces
  the selectors itself.
