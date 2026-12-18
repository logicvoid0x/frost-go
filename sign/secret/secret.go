// FLAG FOR AUDIT: FROST secret operations (RFC 9591 nonce_generate, sign) are the
// Zcash Foundation frost-secp256k1-tr / frost-core crates' (internal/zf). This package
// uses crypto/rand, whose bytes are handed to the library.

// Package secret holds the signer's secret operations: nonce generation and signature
// shares. It draws randomness and handles secret shares, so it is kept apart from the
// public, deterministic sign package (a replicated state machine can check that it
// never imports this one).
//
// A nonce pair must never sign two different messages: two shares from the same
// nonces reveal the secret share. Persist nonces before publishing their commitment,
// bind each to one session, and erase it once used (see the noncestore package).
package secret

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/internal/zf"
	"github.com/logicvoid0x/frost-go/sign"
)

// Nonces is a signer's secret nonce pair (d, e) for one commitment.
type Nonces struct {
	Hiding  group.Scalar
	Binding group.Scalar
}

// NonceGenerate is RFC 9591 nonce_generate: H3(random ‖ share) (frost-core
// `Nonce::new` with these random bytes). The zero scalar if it fails.
func NonceGenerate(random [32]byte, share group.Scalar) group.Scalar {
	n, err := zf.NonceGenerate(random, share.Bytes())
	if err != nil {
		return group.Scalar{}
	}
	s, err := group.ParseScalar(n[:])
	if err != nil {
		return group.Scalar{}
	}
	return s
}

// NewNonces draws (d, e) for share from r (crypto/rand when nil), as frost-core
// `SigningNonces::new` does: hiding first, then binding.
func NewNonces(r io.Reader, share group.Scalar) (Nonces, error) {
	if r == nil {
		r = rand.Reader
	}
	var a, b [32]byte
	if _, err := io.ReadFull(r, a[:]); err != nil {
		return Nonces{}, err
	}
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return Nonces{}, err
	}
	n := Nonces{Hiding: NonceGenerate(a, share), Binding: NonceGenerate(b, share)}
	if n.Hiding.IsZero() || n.Binding.IsZero() {
		return Nonces{}, errors.New("frost: nonce generation failed")
	}
	return n, nil
}

// Commitment is (d·G, e·G) as 33-byte points.
func (n Nonces) Commitment() (hiding, binding [33]byte, err error) {
	if n.Hiding.IsZero() || n.Binding.IsZero() {
		return hiding, binding, errors.New("frost: zero nonce")
	}
	return zf.NonceCommit(n.Hiding.Bytes(), n.Binding.Bytes())
}

// Zero overwrites the nonces.
func (n *Nonces) Zero() {
	n.Hiding.Zero()
	n.Binding.Zero()
}

// Sign computes signer id's signature share with frost-secp256k1-tr `round2::sign`
// (with the session's tweak as `sign_with_tweak` applies it). share is the raw secret
// share of the group key; the nonces must match id's commitment in the session.
func Sign(sg *sign.Signing, id uint32, share group.Scalar, n Nonces) (group.Scalar, error) {
	if _, err := sg.Commitment(id); err != nil {
		return group.Scalar{}, err
	}
	z, err := sg.Session().Sign(uint16(id), share.Bytes(), n.Hiding.Bytes(), n.Binding.Bytes())
	if err != nil {
		return group.Scalar{}, errors.New("frost: nonces do not match the signer's commitment or the share is invalid")
	}
	return group.ParseScalar(z[:])
}
