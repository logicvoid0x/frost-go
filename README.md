# frost-go

FROST threshold Schnorr signatures for Go, over secp256k1 in the Bitcoin Taproot
(BIP-340) variant, with a distributed key generation (DKG) that has publicly verifiable
complaints.

A t-of-n group holds one key: any t members can produce an ordinary 64-byte BIP-340
signature, no member ever holds the whole key, and the signature is indistinguishable
from a single-signer Taproot signature on chain.

The cryptography is the [Zcash Foundation's FROST crates](https://github.com/ZcashFoundation/frost)
(`frost-core` / `frost-secp256k1-tr` 3.0.0, RFC 9591), linked through cgo and checked
against their test vectors. frost-go adds a Go API, a transport-agnostic DKG with
encrypted shares and complaint proofs, Taproot tweaks, encrypted key storage and a
crash-safe nonce store.

> **Status: v0.x, not audited.** The code was extracted from
> [Keystone](https://github.com/logicvoid0x/keystone), where it runs a Bitcoin custody
> set, and has extensive tests, but it has had no independent security audit. Files
> that handle keys, nonces or proofs are marked `FLAG FOR AUDIT`. Review it before
> protecting real funds with it.

## Packages

| Package | What it does | Randomness / I/O |
| --- | --- | --- |
| [`sign`](sign) | Keys and Taproot tweaks, signing sessions, share verification, aggregation, BIP-340 verification | None: deterministic |
| [`sign/secret`](sign/secret) | Nonce generation and signature shares | Randomness |
| [`dkg`](dkg) | DKG checks: commitments, proofs of knowledge, share encryption, DLEQ complaint resolution, finalization | None: deterministic |
| [`dkg/secret`](dkg/secret) | Polynomials, proofs of knowledge, share encryption, DLEQ proofs | Randomness |
| [`dkg/participant`](dkg/participant) | Runs one member through a DKG; you move the messages | Randomness |
| [`dealer`](dealer) | Trusted-dealer key generation (tests, centralised setups) | Randomness |
| [`group`](group) | secp256k1 types and encodings; `KeyShare`, the link between key generation and signing | None |
| [`keystore`](keystore) | Encrypted key-share files (Argon2id + AES-256-GCM) | File I/O |
| [`noncestore`](noncestore) | Encrypted, crash-safe nonce database that prevents nonce reuse | File I/O |

Key generation and signing are independent: `dkg/participant` and `dealer` produce a
`group.KeyShare`, and signing only needs its secret, verifying share and group key. Use
the DKG with your own signer, or the signer with keys from elsewhere.

The deterministic packages (`sign`, `dkg`, `group`) can be used inside a replicated
state machine such as a blockchain: given the same inputs they produce the same outputs
on every machine. Keep the `secret` packages out of such code.

## Requirements

- Go 1.26.10 or newer, with cgo enabled.
- Rust 1.85 or newer ([rustup](https://rustup.rs)), to build the native library from
  source on your machine. No compiled code is shipped in this repository.
- A C compiler for cgo. [zig](https://ziglang.org) 0.15.x (`zig cc`) is the tested one
  and works on every supported platform, including cross-compiling.
- Platforms: Windows x64, Linux x64 and Linux arm64. macOS is not supported yet.

## Setup

The Go packages link a static library, `libfrostgo.a`, compiled from the Rust crate in
`internal/zf/rust` by your local Rust toolchain. Go cannot run that build by itself, so
it is one extra step, once per frost-go version and platform:

```sh
go get github.com/logicvoid0x/frost-go@v0.1.0

# Build libfrostgo.a; prints the CGO_LDFLAGS line to use.
go run github.com/logicvoid0x/frost-go/cmd/frostgo-lib@v0.1.0
export CGO_LDFLAGS="-L$HOME/.cache/frost-go/v0.1.0/linux_amd64"   # the printed directory

# Linux x64 (use aarch64-linux-gnu on arm64, x86_64-windows-gnu on Windows)
export CGO_ENABLED=1 CC="zig cc -target x86_64-linux-gnu"
go build ./...
```

`frostgo-lib` copies the crate source embedded in it to your user cache directory and
runs `cargo build --release --locked` there, which downloads the exact crate versions
pinned in `Cargo.lock` from crates.io. It writes `libfrostgo.a` to a per-version
directory (or to `-out <dir>`). To build for another platform, pass `-goos` and
`-goarch` and add that Rust target first, for example
`rustup target add aarch64-unknown-linux-gnu`. Without the library, `go build` fails with
`unable to find dynamic system library 'frostgo'` (zig) or `cannot find -lfrostgo` (gcc).

On Windows the Rust toolchain should use the GNU host
(`rustup set default-host x86_64-pc-windows-gnu`, then reinstall stable) unless Visual
Studio's build tools are installed: Cargo needs a host linker for build scripts.

## Usage

[`example_test.go`](example_test.go) is a complete, tested program: a 2-of-3 DKG
followed by a signature. In outline:

```go
// Every member: the run's public parameters, the same for all.
cfg := participant.Config{
    Domain:    "my-app",                       // unique per application
    Session:   epoch,                          // numbers this key generation
    Context:   dkg.PoKContext("my-app", epoch),
    Threshold: 2,
    Members:   members,                        // {ID, encryption public key}, sorted
    EvenY:     true,                           // Taproot convention
}
poly, _ := dkgsecret.NewPolynomial(nil, cfg.Threshold) // persist it before step 1
p, _ := participant.New(cfg, myID, myEncKey, poly)

c, _ := p.Commitment(nil)          // 1. broadcast; check others' with dkg.VerifyCommitment
ds, _ := p.Deal(nil)               // 2. send each dkg.Dealing to its recipient
s, err := p.Open(dealer, c, ct)    // 3. per dealer; on participant.ErrBadShare:
cmp, _ := p.Complain(nil, dealer)  //    publish it; anyone runs dkg.ResolveComplaint
ks, _ := p.Finalize(qualified, shares) // 4. this member's group.KeyShare
```

Signing, with the `KeyShare`s of the participating signers:

```go
key, _ := sign.NewKey(groupKey, group.TapTweak(groupKeyPoint, nil)) // BIP-86 output key

n, _ := secret.NewNonces(nil, ks.Secret)  // round 1: each signer, then publish n.Commitment()
sg, _ := sign.NewSigning(key, msg, commitments) // the coordinator fixes msg and signers
z, _ := secret.Sign(sg, myID, ks.Secret, n)     // round 2: each signer's share
ok := sg.VerifyShares([]uint32{id}, []group.Point{verifyingShare}, z)
sig, _ := sg.Aggregate(shares)                  // 64-byte BIP-340 signature
```

### The DKG

A Pedersen (Joint-Feldman) DKG with proofs of knowledge, as in FROST KeyGen (Komlo and
Goldberg, 2020):

1. **Commit.** Each member draws a polynomial of degree t−1, publishes commitments to its
   coefficients and a Schnorr proof of knowledge of its secret, bound to a context.
2. **Deal.** It encrypts its polynomial's value at every other member to that member's
   encryption key (ECDH, HKDF-SHA256, AES-256-GCM).
3. **Complain.** Each member checks its shares against the commitments. For a bad one it
   reveals the ECDH secret with a DLEQ proof, so **anyone** can decrypt the disputed
   share and decide who cheated (`dkg.ResolveComplaint`): the dealer, or a lying
   complainer. No trusted party is needed to settle disputes.
4. **Finalize.** Over the qualified dealers, the group key and each member's verifying
   share follow from the commitments (`dkg.AggregateCommitments`); each member sums its
   shares into its secret share.

frost-go does not move messages, enforce deadlines or decide the qualified set: a
blockchain, a coordinator or a broadcast channel does that, and every member must agree
on the qualified set.

### Domain separation

Proofs and keys are bound to labels you choose, so data from one application cannot be
replayed in another:

- `dkg.Domain("my-app")`: the DLEQ challenge tag (`my-app/dleq`) and the share-encryption
  key label (`my-app/dkg-share`).
- The proof-of-knowledge context (for example `dkg.PoKContext(chainID, epoch)`) and the
  DKG session number.
- `keystore.SharesAD("my-app", epoch)`: associated data of a shares file.
- `noncestore.Options{Label: "my-app/noncestore/v2"}`: the nonce store's key label.

### Nonces: the one rule you must not break

A nonce pair must never sign two different messages: two signature shares made with the
same nonces reveal the signer's secret share. `noncestore` enforces this for you:
nonces are written (fsync) before their commitment is published, bound to exactly one
session before signing, and replaced by the signature share once used. Its records
are encrypted under the key share, so a copy of the file reveals nothing without the
share. **Never restore a nonce store from a backup.** If one is lost, have your
coordinator discard that signer's unused commitments.

## Developing frost-go

The Rust crate in `internal/zf/rust` is a thin C interface over the Zcash Foundation
crates. In a checkout, `make lib` builds `libfrostgo.a` into
`internal/zf/lib/<goos>_<goarch>/`, where the package finds it without `CGO_LDFLAGS`.
Those files are never committed.

```sh
make lib         # build libfrostgo.a for this machine with the local Rust
make test lint   # Go and Rust tests, go vet, gofmt
```

CI builds the library from source on Linux x64, Linux arm64 and Windows before testing,
and checks that the declared minimum, Rust 1.85, still builds and passes.

Different Rust versions produce different bytes for `libfrostgo.a`; the behaviour is the
same, since the code is deterministic. A project that needs byte-identical release
binaries should pin its Rust version in its own build.

## Compatibility with Keystone

frost-go reproduces Keystone's FROST outputs byte for byte when given Keystone's labels:
`dkg.Domain("Keystone")`, `noncestore.Options{Label: "keystone/noncestore/v2"}` and
`keystore.SharesAD("keystone", epoch)`. It also reads the nonce stores and share files
Keystone wrote. `internal/keystonecompat` checks this against golden data produced by
Keystone's original code.

## Licence

Apache-2.0 (see [LICENSE](LICENSE)). `libfrostgo.a`, and so any program linked with it,
contains code from the Rust crates listed, with their licences, in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); include those notices when you
distribute such a program.
