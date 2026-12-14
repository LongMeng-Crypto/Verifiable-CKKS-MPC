# Verified Goldilocks clients with the Lattigo MPC server

This integration adds V2 Plonky3 proofs to Aikata's `mpfhe-2` testbed. It leaves `crates/mpc`, its V1/V2 proof formats, and the reference benchmarks unchanged. The Rust package has its own workspace and lockfile. Its active AIR contains only the V2 fused relation; unused variant/layout switches and legacy serialization helpers have been removed without changing the public statement or proof format. Original imported sources remain local under `vendor/aikata`; the working Go copy is self-contained here.

## Paper end-to-end benchmark

From the MPC repository root:

```bash
bash scripts/benchmark_mpfhe_e2e.sh
```

The script runs the two Lattigo server rings (`N=8192`, `N=65536`) with both FRI
profiles (`B8/Q100`, `B16/Q75`). All four cases use the same client parameters,
two parties, and 4096-coefficient modulo-eight adder. The default is three
independent key setups per case. Each setup performs one warmup request and ten
measured requests with the registered key, fresh request context and ciphertexts.
To choose a smaller correctness run:

```bash
RAYON_NUM_THREADS=4 GOMAXPROCS=4 bash scripts/benchmark_mpfhe_e2e.sh artifacts/mpfhe-e2e-smoke 1 1 0 65536 b16
```

The full run defaults to eight Rayon workers, `GOMAXPROCS=8`, and an 8 GiB Go GC
target. It runs one case at a time under the 16 GiB memory guard, which preserves
at least 8 GiB of available headroom. The guard applies a per-process address-space
limit and polls process-group RSS. It first derives the public parameters and
estimates the raw persistent key payload before generating evaluation keys.

The large-ring preset is the [pinned audited candidate](audited-server.json).
The script checks its exact public parameter digest and exports the parameter
record and per-key estimates. The lowest checked MATZOV estimate for the
candidate is approximately 139.3 bits and comes from the down-switching key.
The N8192 group has toy FHE parameters. Proof soundness follows the separate
per-proof ZK policy described below.

`comparison.md` and `comparison.csv` summarize setup, local online latency,
server evaluation, correctness, precision, payloads and peak group RSS.
`proofs.csv` keeps all six proof rows per case. `server_phases.csv` and
`communication.csv` break down server operations and logical protocol payloads.
The setup timer includes key registration, proof generation and verification,
evaluation key generation, and evaluator construction. The online timer begins
at input encryption and ends after joint decoding. Local process and file costs
inside that interval are included. Timings are summarized by median and IQR;
the guard peak is sampled over the complete setup and its requests.

Precision uses centered distance from the ideal digit on the `q/8` grid. The
local harness computes max absolute error and RMSE in digit units, before and
after flooding, outside the latency timer. It records only these error summaries.
Communication uses serialized proof bytes, eight-byte Goldilocks coefficients,
and Lattigo `BinarySize` for key messages. The counter charges one copy per
recipient, including the relinearization aggregate broadcast and evaluation keys
installed on the server. Public parameter and CRS definitions, message framing,
network transport, and internal JSON artifacts are outside this payload model.
Run directories under `artifacts/` contain private witnesses and remain local.


## Run the per-proof benchmark

From the repository root:

```bash
bash scripts/benchmark_mpfhe.sh
```

This builds native release binaries, then runs B8 and B16 serially. Each profile measures **six proofs separately** using three measured repetitions and one warmup. To choose counts or one profile:

```bash
bash scripts/benchmark_mpfhe.sh artifacts/mpfhe-run 10 1 both
bash scripts/benchmark_mpfhe.sh artifacts/mpfhe-b8 10 1 b8
bash scripts/benchmark_mpfhe.sh artifacts/mpfhe-b16 10 1 b16
```

Results are `comparison.md`, `comparison.csv`, `machine.json`, and each profile's `summary.json`. Each proof retains its raw timing samples, security calculation, compact proof, public expected statement, and private witness in its party directory. The whole run directory is private and ignored by Git; it contains secrets and must not be shared as a public benchmark artifact.

The default performance setting is eight Rayon workers and eight Go workers. `RAYON_NUM_THREADS=4 GOMAXPROCS=4` overrides it. Compilation uses one Cargo job. Both compilation and execution run through the 16 GiB memory guard, which also reserves at least 8 GiB of RAM. It uses inherited per-process address-space limits plus aggregate process-group RSS polling, not a kernel-enforced aggregate RSS limit. A guard failure stops the run; do not increase its budget automatically.

Requirements are Rust 1.96, curl, tar and sha256sum. The scripts automatically bootstrap official Go 1.26.11 for Linux amd64 into the ignored build directory and verify its pinned archive SHA-256. This machine already has the verified toolchain cached there. Set `GO_BIN=/path/to/go` to use another compatible Go installation. The build script obtains the pinned Plonky3 checkout using the repository bootstrap script and reuses its four reviewed patches. It does not update dependencies. `CARGO_HOME`, `GOMODCACHE`, `GOCACHE`, and `MPFHE_CARGO_TARGET_DIR` can select existing caches.

## Workflow and proof scope

| Proof | Producer | What it proves |
| --- | --- | --- |
| KG-PK 0 | Party 0 | `b_0 = -a*s_0 + e_0`, ternary secret, exact weight, small error range |
| KG-PK 1 | Party 1 | The same relation for its registered share |
| ENC batch 0 | Party 0, acting as input client | Three ordered Boolean encryptions under the registered joint public key, in one direct batch STARK |
| ENC batch 1 | Party 1, acting as input client | The same three-lane statement for its own input |
| DEC-PK 0 | Party 0 | `d_0 = C1*s_0 + r_0`, flooding range, and reopening its registered key with the same `s_0` |
| DEC-PK 1 | Party 1 | The same statement for its own authorized final-ciphertext share |

Each party supplies one vector of 4096 digits in `[0,7]`, represented by three independently randomized encryptions of Boolean bit planes. The server computes their coefficient-wise sum modulo eight through a Boolean full adder on slots. It bridges and boosts all six input ciphertexts, evaluates the adder, refreshes its three output bit ciphertexts, runs three cleanup passes and packing, then deflates, switches rings, and bridges back. The two verified decryption shares recover one result vector. All 4096 decoded coefficients are checked against the local test inputs.

Rust's party-local CSPRNG and exact samplers generate the actual key shares, encryption randomness, small errors, and flooding used by this flow. Go imports the exact same small secret for both evaluation-key embeddings. The verified path never calls the imported `EncryptGold`, `GoldPKShare`, or `DecryptionShare` sampling routines. The local testbed coordinates the party processes; it is not a distributed transport implementation.

The key-registration context excludes the online request identifier, so the registered key and its proofs can be reused. ENC and DEC retain their exact request bindings.

The registry verifies both KG proofs before public-key aggregation, each ENC batch before releasing its ciphertexts, and both DEC proofs before combining shares. It binds party, ordered bit index, roster, key, session, request, actual server configuration, and complete public coefficients. A DEC statement includes both final `C0` and `C1`. The batch verifier requires **each AIR's lookup terminal to be zero independently**, so cross-instance errors cannot cancel.

The minimal ENC change keeps the reference quadratic digit8 constraints and adds Boolean validity on the actual message expression `x = (w-e0)/kappa`: `x*(x-1)=0`. It does not introduce a different encoder or a separately unconstrained message witness. Three ENC AIRs are aggregated by the official batch-STARK backend; there is no recursive proof in this integration.

## Parameters

| Parameter | Integration value |
| --- | --- |
| Parties / client ring | 2 / `N=4096`, `X^4096+1` |
| Client modulus | `18446744069414584321` (Goldilocks) |
| Per-party secret | Sparse ternary, exact weight 256 |
| Encryption randomness | Independent ternary coefficients |
| Small errors | Truncated discrete Gaussian, sigma 3.2, bound 26 |
| Input representation | Three Boolean bit planes, input lift `(q-1)/2048 = 9007199252643840` |
| Client scale metadata | Rational `q/2048`; coefficient lift uses the integer above |
| Output decoding grid | `q/8`, distinct from the input lift |
| Per-party flooding | Sigma `2^55.5`, exact bound `366857376337484500` |
| Challenge field | Cubic Goldilocks extension; conservative 191-bit modulus count |
| Hash / hiding | SHA-256 Merkle and transcript; three random codewords; four salt fields per leaf |
| B8 | Blowup 8, 100 queries, maximum fold 8, final polynomial 64, zero grinding |
| B16 | Blowup 16, 75 queries, maximum fold 8, final polynomial 64, zero grinding |
| Default Lattigo server | Large ring `N=8192`; imported Q/P chains and bootstrapping settings |

The actual AIRs must pass the existing proven-LDR 128-bit gate with at least 144 bits of non-hash margin before LDE allocation. At N4096 the calculated non-hash margins are approximately 146.76/146.45 for KG, 146.07/145.66 for the complete three-lane ENC batch, and 146.69/146.30 for DEC at B8/B16. Batch counting sums constraints, openings and lookup interactions; its DEEP bound conservatively rounds the total committed quotient chunks upward to a power of two. Per-proof JSON stores the exact geometry and report.

This target concerns proof soundness under the documented proven round-by-round model. **The retained default Lattigo server parameters are toy parameters and do not give 128-bit FHE security.** Evaluation-key shares, bridge execution, evaluation and bootstrapping have no ZK correctness proofs. Circuit ranges do not prove honest sampling distributions; collaborative noise generation and simulation-based MPC security remain outside scope. The original parameter review remains in local ignored reports.

Client, server and ZK settings are separate: client validation is in `rust/src/protocol.rs`, FRI profiles are reused from the reference dependency, and server settings are derived in `server/verified/runner.go` from `server/setup.go`. The Go executable accepts an optional `--server-config` JSON override while checking that client settings remain consistent. The large-ring benchmark selects the reviewed preset explicitly using `--server-log-n 16`. The actual resulting primes and workload are included in the server configuration digest and saved in `parameters.json`.

## Measurements and tests

`Prover` includes trace construction/checking, public setup, proof generation, and compact serialization. Its trace and setup components are also listed separately. Measured proof-core samples use fresh hiding randomness. `Verifier preprocessing` includes public AIR construction, deterministic public commitment preparation and verifier metadata preparation. `Verification` includes compact proof decoding/public-opening reconstruction and cryptographic verification; it excludes that preprocessing. `Cold verification` uses the first verification in a fresh verifier process, including preprocessing. Raw component and sample timings remain in JSON. Peak memory is the whole Rust process peak, including preparation, not an incremental proof-only allocation.

Server setup, official evaluation-key generation, server evaluation and total wall time are separate from ZK timings. The two KG proofs are reusable key setup; the two ENC and two DEC proofs form the online request. Proof size counts one compact transmitted proof and excludes public ciphertext/key data. A public verifier reconstructs deterministic public openings locally.

Run the serial correctness suite and one full N4096 flow for each profile:

```bash
bash scripts/test_mpfhe.sh
```

Development checks use four Rust/Go workers, one Cargo job and one test thread. They check both profiles, all three proof relations, full-size actual-AIR security, fresh hiding, compact opening reconstruction, nonzero/canceling lookup terminals, wrong ranges and secret weights, non-Boolean messages, ring-equation mutations, batch ordering, metadata, and fail-closed application gates. The complete flows verify six proofs each and require every digit sum to decrypt correctly. These are correctness checks, not eight-thread benchmark results.

## Files for further development

| Path | Responsibility |
| --- | --- |
| `rust/src/protocol.rs` | New statement version, canonical typed context and client parameter checks |
| `rust/src/specialized.rs` | Isolated V2 radix-4/range/HW AIR and minimal Boolean extension |
| `rust/src/backend.rs`, `compact.rs` | Direct batch proving/verifying, SHA-256 hiding backend, security gate, compact public openings |
| `rust/src/cli.rs` | Party-local actual witnesses, wire files, prover and fresh public verifier measurements |
| `server/interop.go` | Exact small-secret import and evaluation keys under the verified joint public key |
| `server/keygen.go` | One extraction of the original evaluation-key generation body into a reusable helper |
| `server/verified/registry.go` | Typed public statements and fail-closed KG/ENC/DEC admission |
| `server/verified/workload.go` | Two-input Boolean adder over the existing official server operations |
| `server/verified/runner.go` | Six-proof orchestration, parameter fingerprint and correctness check |
| `server/setup.go`, `server.go`, `bridge.go` | Imported parameters, evaluation/bootstrapping and public bridge with the original algorithms and normalized function comments |

The retained Go tests cover exact secret import, the upstream one-client regression, and fail-closed admission. Duplicate noise diagnostics and alternate-size profiling tests were removed; original supplied sources remain local under `vendor/aikata`. All maintained functions have one English purpose comment.
