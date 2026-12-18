// FLAG FOR AUDIT: Pedersen DKG public checks by frost-core (internal/zf): verifiable
// secret sharing and the proof of knowledge of a_0 bound to the caller's context.

// Package dkg is the public, deterministic side of a Pedersen (Joint-Feldman)
// distributed key generation with proofs of knowledge, as in FROST KeyGen (Komlo and
// Goldberg, 2020), extended with encrypted shares and publicly verifiable complaints.
// It has no randomness and no I/O, so a replicated state machine (or any verifier) may
// import it; the secret side is in dkg/secret, and dkg/participant runs one member.
//
// The protocol, for n members with identifiers and a threshold t:
//
//  1. Commit: each member (as a dealer) draws a polynomial f of degree t−1 and
//     publishes a Commitment: C_j = a_j·G for every coefficient and a Schnorr proof of
//     knowledge of a_0 bound to a context (VerifyCommitment checks it).
//  2. Deal: for every other member i the dealer encrypts f(i) to i's encryption key
//     (ECDH, HKDF-SHA256, AES-256-GCM; ShareKey, SealShareWithNonce).
//  3. Complain: each recipient decrypts its share and checks f(i)·G = Σ_j i^j·C_j
//     (CheckShare). If the check fails it reveals the ECDH secret with a DLEQ proof; a
//     verifier runs ResolveComplaint to blame either the dealer or the complainer.
//  4. Finalize: over the qualified dealers Q the group key is Y = Σ C_{v,0}
//     (AggregateCommitments) and each member's verifying share is Y_i = Σ_j i^j·C_j
//     (VerifyingShare); each member's secret share is s_i = Σ_{v∈Q} f_v(i).
//
// How messages travel, the phase deadlines and who decides the qualified set are the
// caller's: a blockchain, a coordinator or a broadcast channel.
//
// Domain separation: proofs and keys are bound to a Domain (labels in hashes and key
// derivation) chosen by the application, so data from one protocol cannot be replayed
// in another. Pick a unique name per application.
package dkg

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/internal/zf"
)

// Domain names the application, for domain separation: it prefixes the DLEQ tag
// ("<name>/dleq") and the share-key derivation label ("<name>/dkg-share").
type Domain string

// DLEQTag is the BIP-340 tag of the DLEQ challenge.
func (d Domain) DLEQTag() string { return string(d) + "/dleq" }

// ShareKeyInfo is the HKDF info prefix of share encryption keys.
func (d Domain) ShareKeyInfo() string { return string(d) + "/dkg-share" }

// Commitment is a dealer's round-one message: the commitments C_j = a_j·G to its
// polynomial's coefficients (C_0 first) and a 64-byte proof of knowledge of a_0.
type Commitment struct {
	Coefficients []group.Point
	Proof        []byte
}

// ErrBadCommitment is a commitment with the wrong number of coefficients or an
// invalid proof of knowledge.
var ErrBadCommitment = errors.New("dkg: invalid commitment")

// PoKContext is a proof-of-knowledge context: prefix ‖ session (8 bytes, big-endian),
// for example a chain id and a key epoch. The challenge is HDKG(ctx ‖ id ‖ C_0 ‖ R).
func PoKContext(prefix string, session uint64) []byte {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], session)
	return append([]byte(prefix), e[:]...)
}

// VerifyCommitment checks that dealer's commitment has threshold coefficients and a
// valid proof of knowledge of a_0 bound to ctx.
func VerifyCommitment(ctx []byte, dealer, threshold uint32, c Commitment) error {
	if threshold == 0 || len(c.Coefficients) != int(threshold) {
		return fmt.Errorf("%w: %d coefficients, want %d", ErrBadCommitment, len(c.Coefficients), threshold)
	}
	if !VerifyProofOfKnowledge(ctx, dealer, c.Coefficients[0], c.Proof) {
		return fmt.Errorf("%w: proof of knowledge of dealer %d", ErrBadCommitment, dealer)
	}
	return nil
}

// VerifyProofOfKnowledge checks a dealer's proof σ = (R, μ) of a_0 for C_0 (64 bytes:
// x-only R ‖ μ): R == μ·G − c·C_0, with the challenge over ctx (nil: frost-core's own).
func VerifyProofOfKnowledge(ctx []byte, id uint32, c0 group.Point, proof []byte) bool {
	short, err := group.Identifier(id)
	if err != nil {
		return false
	}
	cb, err := group.SerializePoint(c0)
	if err != nil {
		return false
	}
	return zf.VerifyKnowledge(ctx, short, cb, proof)
}

// EvalCommitment is Σ_j id^j·C_j, the public image f(id)·G of the polynomial committed
// to by cs (cs[0] is a_0·G), with frost-core `VerifyingShare::from_commitment`. It is
// the zero Point (the identity) when it cannot be computed.
func EvalCommitment(cs []group.Point, id uint32) group.Point {
	short, err := group.Identifier(id)
	if err != nil {
		return group.Point{}
	}
	enc := make([][33]byte, len(cs))
	for j := range cs {
		if enc[j], err = group.SerializePoint(cs[j]); err != nil {
			return group.Point{}
		}
	}
	y, err := zf.EvalCommitment(enc, short)
	if err != nil {
		return group.Point{}
	}
	p, err := group.ParsePoint(y[:])
	if err != nil {
		return group.Point{}
	}
	return p
}

// CheckShare reports whether share is the value at recipient of the polynomial
// committed to by cs: share·G == Σ_j recipient^j·C_j.
func CheckShare(share group.Scalar, cs []group.Point, recipient uint32) bool {
	return group.EqualPoints(group.MulBase(&share), EvalCommitment(cs, recipient))
}
